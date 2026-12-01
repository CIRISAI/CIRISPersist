//! **The `licensure:{authority_id}` status fold** (v42.0.0, CIRISPersist#814
//! part 2, CC 3.1.1 / CIRISConstitution#100 ask 3).
//!
//! Two normative semantics the registry row could already express and this
//! crate could not read:
//!
//! * **`revoked` is ABSORBING; `suspended` is reversible.** A later status row
//!   may lift a suspension; nothing lifts a revocation. A re-licence is a *new*
//!   licence under a new authority attestation, never a status transition. So
//!   once a live `revoked` exists for a `(subject, authority_id)`, the fold is
//!   exactly `{Revoked}` — no later `issued` can dilute it, and a consumer MUST
//!   NOT infer one status from another.
//! * **More than one status may be live at once.** `issued` + `probation` is
//!   two facts, not a blended state, so the fold produces a **set** and
//!   consumers compose it. A scalar would have to pick a winner, and every rule
//!   for picking one is a policy this substrate does not own.
//!
//! # Why a set rather than "latest wins"
//!
//! Latest-wins is the shape that looks obviously right and quietly discards a
//! fact. A licence carrying `issued` and `restricted` concurrently is a licence
//! that exists and is limited; collapsing to whichever row arrived last reports
//! either an unlimited licence or no licence at all, depending on arrival
//! order — and arrival order across a mesh is not a fact about the licence.

use super::{Attestation, FederationDirectory};

/// The `licensure:` dimension prefix. A dimension is
/// `licensure:{authority_id}`, optionally with a `:v{n}` suffix.
pub const LICENSURE_DIMENSION_PREFIX: &str = "licensure:";

/// The CC 3.1.1 licensure status vocabulary, widened by
/// CIRISConstitution#100 ask 3.
///
/// Closed on purpose: an unrecognized status is NOT folded (see
/// [`status_set_for`]), because a status nobody has defined cannot be composed
/// against `revoked`'s absorption rule, and guessing would be the fail-open
/// direction on a plane that decides whether someone may practise.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LicensureStatus {
    /// The licence exists and is unrestricted.
    Issued,
    /// Live, under heightened supervision.
    Probation,
    /// Live, with named limits on scope of practice.
    Restricted,
    /// Live but not currently exercisable — **reversible**. A later row may
    /// lift it.
    Suspended,
    /// **Terminal and absorbing.** Nothing lifts a revocation; a re-licence is
    /// a new licence under a new authority attestation.
    Revoked,
    /// Expired without renewal — an administrative end, not an adverse one.
    Lapsed,
    /// Voluntarily given up by the holder.
    Surrendered,
    /// Downgraded to a narrower class.
    Reduced,
}

impl LicensureStatus {
    /// The wire value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            LicensureStatus::Issued => "issued",
            LicensureStatus::Probation => "probation",
            LicensureStatus::Restricted => "restricted",
            LicensureStatus::Suspended => "suspended",
            LicensureStatus::Revoked => "revoked",
            LicensureStatus::Lapsed => "lapsed",
            LicensureStatus::Surrendered => "surrendered",
            LicensureStatus::Reduced => "reduced",
        }
    }

    /// Inverse of [`Self::as_str`]. `None` for anything outside the closed set.
    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "issued" => Some(LicensureStatus::Issued),
            "probation" => Some(LicensureStatus::Probation),
            "restricted" => Some(LicensureStatus::Restricted),
            "suspended" => Some(LicensureStatus::Suspended),
            "revoked" => Some(LicensureStatus::Revoked),
            "lapsed" => Some(LicensureStatus::Lapsed),
            "surrendered" => Some(LicensureStatus::Surrendered),
            "reduced" => Some(LicensureStatus::Reduced),
            _ => None,
        }
    }

    /// Every member, for exhaustive callers. Hand-written, and a test pins that
    /// it stays exhaustive — a consumer picking a subset by hand is the #637
    /// defect (a duty-conferral card shipped able to confer three of five).
    pub const ALL: &'static [LicensureStatus] = &[
        LicensureStatus::Issued,
        LicensureStatus::Probation,
        LicensureStatus::Restricted,
        LicensureStatus::Suspended,
        LicensureStatus::Revoked,
        LicensureStatus::Lapsed,
        LicensureStatus::Surrendered,
        LicensureStatus::Reduced,
    ];
}

/// The `authority_id` a `licensure:` dimension names, or `None` if the
/// dimension is not a licensure dimension or names an empty authority.
///
/// A trailing `:v{n}` is part of neither the prefix nor the authority: the
/// dimension `licensure:acme:v1` is authority `acme`.
///
/// v62 (CC rc21, CC 3.1) — a KEY authority is written into the dimension as
/// its bare thumbprint segment (`licensure:<43 base64url>:v1`) and read back
/// as the identity-ref it names
/// ([`key_segment::key_id_of_param`](super::namespace::key_segment::key_id_of_param)),
/// so the authority this returns compares with key ids (`attesting_key_id`,
/// `lookup_public_key`, `status_set_for`'s `authority_id`) by equality. An
/// earlier-form id is returned as itself.
///
/// The dimension must RESOLVE to `licensure:{authority_id}` through the
/// namespace matcher ([`key_segment::bound_key_param`](super::namespace::key_segment::bound_key_param)).
/// CC rc21: an identity-ref URN written where the authority goes matches no
/// family, so it names no authority (`None`), never `urn`.
#[must_use]
pub fn authority_of(dimension: &str) -> Option<std::borrow::Cow<'_, str>> {
    if !dimension.starts_with(LICENSURE_DIMENSION_PREFIX) {
        return None;
    }
    let (family, authority) = super::namespace::key_segment::bound_key_param(dimension)?;
    if family != LICENSURE_FAMILY || authority.is_empty() {
        return None;
    }
    Some(std::borrow::Cow::Owned(
        super::namespace::key_segment::key_id_of_param(&authority).into_owned(),
    ))
}

/// The registry family a licensure dimension resolves to.
pub const LICENSURE_FAMILY: &str = "licensure:{authority_id}";

/// v62 (CC rc21, CC 3.1) — `licensure:{authority}` for the authority
/// `authority_id` (a key id): the dimension stem a query or producer writes,
/// with a key authority as its bare segment. The inverse of [`authority_of`].
#[must_use]
pub fn licensure_stem_of(authority_id: &str) -> String {
    format!(
        "{LICENSURE_DIMENSION_PREFIX}{}",
        super::namespace::key_segment::family_param_of(authority_id)
    )
}

/// Read the envelope's declared status, if it is in the closed vocabulary.
fn status_of(row: &Attestation) -> Option<LicensureStatus> {
    row.attestation_envelope
        .get("status")
        .and_then(serde_json::Value::as_str)
        .and_then(LicensureStatus::parse_str)
}
