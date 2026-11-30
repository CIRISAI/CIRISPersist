//! v62.0.0 (wave T2) — **the edition-2 twins of the remaining typed-plane
//! builders** (`edition2::typed`): each takes the typed struct (or the
//! earlier builder's inputs) and returns the statement it is, signed by an
//! E0 seed (`fixture_switch`'s model: a seed, or an identity-ref E0 minted;
//! the statement carries `kid_or_keep(..)` of every key id, and the signer
//! signs with `signing_key(..)`). Store a twin with `e2::put_statement(d,
//! &st)`; its row lands in the typed table of its family.
//!
//! | earlier builder / struct | twin |
//! |---|---|
//! | `fed_revocation` / a `SignedRevocation` (an entity with a key) | [`revocation_statement`] |
//! | `FramedOccurrenceRevocation` / a carrier row (`carrier_row`) | [`occurrence_revocation_voice`], one per roster key |
//! | a `takedown_notice:{basis}:v1` scores row | [`takedown_statement`] |
//! | `custody_ack_envelope` + an emitted `custody:ack:v1` row | [`custody_statement`] |
//! | `KeyGrantRow::emit_input` | [`key_grant_statement`] |
//! | a `DeliveryReceipt` literal (`put_delivery_receipt`) | [`delivery_receipt_statement`] |
//! | a `cosign:{pending,signature}:v1` row | [`cosign_statement`] (kept beside the event only) |

use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::{identity_ref, sign_row_statement, thumbprint};
use ciris_verify_core::namespace_match;

use super::names::RowId;
use crate::federation::blobs::GrantWrap;
use crate::federation::custody_ack::CustodyState;
use crate::federation::key_grant::{KeyGrantAxis, KeyGrantRow};
use crate::federation::types::IdentityOccurrenceRevocation;

/// The ms of an instant (fixtures never sign before 1970).
fn ms(at: chrono::DateTime<chrono::Utc>) -> u64 {
    u64::try_from(at.timestamp_millis()).expect("typed_fixtures: an instant after 1970")
}
