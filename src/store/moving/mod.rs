//! CIRISPersist#1389, step 4: moving an SQLite store into the CEG store. The design is `design/ceg-store/step4/MOVE.md`.
//!
//! - [`look`] writes nothing and says what a move would meet.
//! - [`over`] moves. **So far it moves statements only**: a store with a row in any table of facts is refused.

pub mod look;
mod old;
pub mod over;
pub mod tables;
