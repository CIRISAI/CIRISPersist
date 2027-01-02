//! The CEG store: a log of signed statements is the truth, and the index is a cache the log can rebuild.
//!
//! The design is `design/ceg-store/DESIGN.md`; the plan and who builds what is `ceg-store/PLAN.md`.
//! This crate has no dependency on ciris-persist. It knows nothing about who may do what: the Kernel
//! decides, the store keeps and finds.
//!
//! The modules, and the one direction they depend in:
//!
//! ```text
//! files  <-  log  <-  store  ->  index  ->  files
//!   ^                  |
//!   +----- sim --------+      (tests: every file operation recorded, cut, torn, failed)
//! ```
//!
//! `check` (behind the feature of its name) reads the log and an index, and compares them.
//!
//! `types` and `error` are shared by all and are the contract between the parts. Change them only
//! through the lead (see PLAN.md, "The contract").
#![forbid(unsafe_code)]
#![deny(missing_docs)]

#[cfg(feature = "check")]
pub mod check;
pub mod error;
pub mod files;
pub mod index;
#[cfg(any(unix, windows))]
pub mod lock;
pub mod log;
pub mod sim;
pub mod store;
mod turns;
pub mod types;

pub use error::{Error, Result};
