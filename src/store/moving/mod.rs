//! CIRISPersist#1389, step 4: moving an SQLite store into the CEG store. The design is `design/ceg-store/step4/MOVE.md`.
//!
//! - [`look`] writes nothing and says what a move would meet.
//! - `facts` is the form in which the parts of the store give what becomes of a line of each table.
//! - [`over`] moves. **So far it moves statements only**: a store with a row in any table of facts is refused.

pub(crate) mod facts;
pub mod look;
mod old;
pub mod over;
pub mod tables;
