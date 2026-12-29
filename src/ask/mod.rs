//! Asking: the v62 statement door and the reads behind persist's host
//! surface, on `ciris-kernel` (v62.0.0, the kernel swap).
//!
//! THE SPLIT. One statement's validity is CIRISVerify's. Every rule over a
//! set of rows is `ciris-kernel`'s. Persist keeps the bytes, indexes what a
//! row names and what it waits on, presents rows ([`crate::present`]) and
//! asks. Nothing here decides a rule over rows; nothing here stores a
//! verdict. `FSD/archive/v62_release/CALLER_DUTIES.md` records the duties a store
//! holds; read it before changing anything here.
//!
//! - [`admit`]: the door. Verify says Valid, Waiting or Invalid for ONE
//!   statement; persist's own one-row checks; store the bytes; index names
//!   and waits. A row that names something not held is KEPT and reported as
//!   held, never refused. A row of a registered family with no rule in this
//!   release is kept and concludes nothing.
//! - [`rows`]: gathering. The set of held rows an answer needs (Kernel's
//!   WIRE_MAP section 8), read from storage and presented.
//! - [`route`]: a node's route, read off its `identity:occurrence` row.
//! - [`content_grants`]: the self/family content-grant cascade
//!   (`key_grant:content:v1`): a sealed disclosure's DEK wrapped to the
//!   recipients the Kernel's seat lane reads, served sealed to a live one.
//! - [`disclosures`]: blind members are minted as disclosures and held on the
//!   bytes plane: kept, fetched under the Kernel's audience reading, cut when
//!   an admitted withdrawal of the row is held.
//!
//! Outcomes are answers of the crate over the rows presented, cached in
//! memory only, keyed by the presented row ids.

pub mod accord;
pub mod accord_root;
pub mod addressed;
pub mod admit;
pub mod age_guard;
pub mod agent_keys;
#[cfg(all(test, feature = "sqlite"))]
// Test futures only: the lib-wide warn guards the futures persist hands out
// (`future_size_gate` measures those).
#[allow(clippy::large_futures)]
mod agent_keys_invariants;
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) mod agent_profile;
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) mod agent_record_notes;
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub mod agent_records;
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) mod arriving;
pub mod audience;
pub(crate) mod authority;
#[cfg(all(test, feature = "sqlite"))]
// Test futures only: the lib-wide warn guards the futures persist hands out
// (`future_size_gate` measures those).
#[allow(clippy::large_futures)]
mod authority_invariants;
pub mod blobs;
pub mod builds;
pub mod chunks;
pub mod claim_build;
pub mod claims;
pub mod concluded;
pub mod consent;
pub mod content_grants;
pub mod counters;
pub mod file_trees;
pub(crate) mod removal_ack;
pub mod tree_cache;
pub use counters::{counters, Counters};
#[cfg(all(test, feature = "sqlite"))]
// Test futures only: the lib-wide warn guards the futures persist hands out
// (`future_size_gate` measures those).
#[allow(clippy::large_futures)]
mod content_grants_invariants;
pub mod disclosures;
#[cfg(all(test, feature = "sqlite"))]
// Test futures only: the lib-wide warn guards the futures persist hands out
// (`future_size_gate` measures those).
#[allow(clippy::large_futures)]
mod disclosures_invariants;
pub mod elections;
pub mod halts;
pub mod hello;
pub mod in_force;
pub mod key_grants;
pub mod list_owed;
pub mod manifest_standing;
pub mod mls;
pub mod moderation;
pub mod occurrence_plan;
pub mod owed;
pub mod own_copy;
pub mod party;
pub mod pending;
pub mod person;
pub mod produce;
pub mod quarantine;
pub mod reads;
pub(crate) mod refusal_door;
pub mod refusal_facts;
pub mod relay;
pub mod replies;
pub mod root;
pub mod route;
pub mod route_read;
pub mod rows;
pub mod scoring;
pub mod seats;
pub mod steward;
pub mod takedown;
pub(crate) mod touches;
pub mod verdict_log;
pub mod voice_gate;
pub(crate) mod wait_error;
pub mod withdrawals;
