//! v52.0.0 (CIRISPersist#956) — **a quorum-family's LEAVE and DISSOLVE
//! replicate as amendments.**
//!
//! Since v49 a family record rewrite reaches a peer only as a quorum-proved
//! amendment (`supersede_family_with_quorum` locally, the occupied-id route
//! on replication apply). Two acts had no shape there:
//!
//! - **Dissolve.** An empty roster is refused (`group has no members`), so a
//!   dissolved group stayed live on every peer. A dissolution is now a
//!   TERMINAL amendment: the record is the held record with `dissolved_at`
//!   set and nothing else changed, the quorum signs a change envelope that
//!   carries the same `dissolved_at` (the JCS signing bytes cover it), and it
//!   is judged as an `Add` (a change that moves no one — the strict
//!   direction). A dissolved family has no active members, and every later
//!   write naming it — supersede, widening, revocation, a row placed at it, a
//!   membership reply — is refused [`Error::GroupDissolved`].
//! - **Leave.** Leaving is the member's own act and needs no quorum
//!   (CIRISConstitution#133: forward-only, by the member alone). An amendment
//!   whose ONLY change is removing one member from the record — every other
//!   seat byte-identical, name, founding instant, protocol and entrenchment
//!   unchanged, not a dissolution — is admitted on THAT member's signature
//!   over the change envelope alone, on the local door and on apply.
//!
//! Every check re-derives from the receiving node's own held record.

use super::edition2::fold::{self, reason, Dep};
use super::types::Family;
use super::{Error, FederationDirectory};
