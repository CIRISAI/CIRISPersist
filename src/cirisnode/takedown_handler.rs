//! Takedown-admission orchestration (CIRISPersist#134, v3.6.0; rebuilt on the
//! CC 2.3 tombstone in v55.0.0, CIRISPersist#1007; the notice is a row in
//! v60.0.0, CIRISPersist#803).
//!
//! A takedown notice is a `takedown_notice:{basis}:v1` row (CC 3.1.1): the
//! plane's put door admitted it under the duty-holder rule
//! (`takedown_tombstone::check_takedown_notice_row_admission`, CC 4.5.5).
//! [`process_takedown_admission`] executes a HELD notice row: the row goes
//! to [`Engine::takedown_tombstone`](crate::Engine::takedown_tombstone), which
//! re-verifies its hybrid signature, re-asks CC 4.5.5 of this node's state,
//! and writes ONE bytes-plane tombstone citing the row's `attestation_id`
//! (CC 4.5.3 step 2: one row shape for takedown and purge).
//!
//! The pre-v60 `takedown_notice_from_contribution` is gone with the
//! Contribution: a notice is not re-shaped from a typed envelope any more.

use crate::federation::takedown_tombstone::{is_notice_row, token, TakedownNotice};
