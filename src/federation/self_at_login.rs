//! v6.5.0 (CIRISPersist#183, CEG §8.1.12.7) — the **"self at login"**
//! substrate vocabulary: the attestation-envelope builders + scope
//! tokens + the [`TransportDestination`] type the `Engine`-level login
//! flow ([`crate::Engine::self_at_login`]) composes.
//!
//! # The §8.1.12.7 model
//!
//! An app (`device_class: phone | laptop`) and an agent
//! (`device_class: agent`) are **two occurrences of ONE user identity**.
//! At login they are:
//!
//! 1. **Co-admitted** as two [`crate::federation::IdentityOccurrence`]
//!    rows under one `identity_key` (#153 `put_identity_occurrence`).
//! 2. **Self-DEK-cascaded** so both decrypt the user's
//!    `cohort_scope: self` content (§8.1.12.4 — composed over v6.2.0
//!    [`crate::federation::at_rest_cascade::orchestrate::rekey_self_occurrence_add`]).
//! 3. **Partnered** — a bilateral `consent:partnership_grant` +
//!    `consent:partnership_accept` pair sharing a `bilateral_pair_id`.
//! 4. **Delegated** — `delegates_to(user → agent occurrence)` with the
//!    §8.1.12.7 scope set
//!    `[act_on_behalf, message_io, network_presence, sub_delegation]`.
//! 5. **Promoted** to federation tier (§10.1.5 / #172
//!    [`crate::Engine::attestation_promote`]) so peers verify the
//!    agent's authority — the "show up on the network" emit.
//!
//! These builders produce the attestation **envelopes** (the
//! `attestation_envelope` JSON); the `Engine` flow wraps them in
//! [`crate::federation::types::LocalAttestationInput`] and drives the
//! local-write → promote path. Every envelope carries a `"dimension"`
//! (the local-tier upsert key + §7.5/§10.1.3 gate axis) per the
//! `LocalAttestationInput` contract.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

// ─── §8.1.12.7 delegation scope tokens ─────────────────────────────

/// "act on the user's behalf" — the agent occurrence may take action
/// attributable to the user.
pub const SCOPE_ACT_ON_BEHALF: &str = "act_on_behalf";
/// "send/receive messages as the user" — message I/O authority.
pub const SCOPE_MESSAGE_IO: &str = "message_io";
/// "be present on the network as the user" — the reachability /
/// presence authority that the [`TransportDestination`] rows realize.
pub const SCOPE_NETWORK_PRESENCE: &str = "network_presence";
/// "delegate onward" — the agent may itself issue bounded
/// sub-delegations (FSD-002 §2.2.1 transitive depth).
pub const SCOPE_SUB_DELEGATION: &str = "sub_delegation";

/// The full §8.1.12.7 user→agent delegation scope **set**, in canonical
/// (sorted) order. This is what [`delegates_to_agent_envelope`] stamps
/// when the caller does not narrow it.
pub const SELF_AT_LOGIN_DELEGATION_SCOPE: [&str; 4] = [
    SCOPE_ACT_ON_BEHALF,
    SCOPE_MESSAGE_IO,
    SCOPE_NETWORK_PRESENCE,
    SCOPE_SUB_DELEGATION,
];

// ─── dimension axes ────────────────────────────────────────────────

/// `dimension` for the `delegates_to` login delegation envelope. The
/// `:v1` version segment satisfies the §13.1 dimension-versioning gate
/// (`require_version_segment`); structural primitives are gate-exempt
/// but we version uniformly so a future consumer can gate on it.
pub const DIMENSION_DELEGATES_TO_AGENT: &str = "self:delegates_to:agent_occurrence:v1";
/// v9.3.0 (CIRISPersist#249) — `dimension` for the GENERAL `delegates_to`
/// envelope ([`delegates_to_envelope`]), the §11.10 grant/steward-bind/
/// add-moderator emit ceremonies' edge axis. `delegates_to` is a
/// structural primitive (gate-exempt from the §13.1 dimension gate — only
/// `scores` passes through [`crate::federation::admission::DimensionAdmissionPolicy`]),
/// so this is advisory/routing, not load-bearing; carried for uniformity
/// with [`DIMENSION_DELEGATES_TO_AGENT`].
pub const DIMENSION_DELEGATES_TO: &str = "self:delegates_to:v1";
/// `dimension` for the partnership-grant consent envelope. Carries the
/// `:v1` version segment the `scores` admission gate
/// (`require_version_segment`) requires.
pub const DIMENSION_PARTNERSHIP_GRANT: &str = "consent:partnership_grant:v1";
/// `dimension` for the partnership-accept consent envelope.
pub const DIMENSION_PARTNERSHIP_ACCEPT: &str = "consent:partnership_accept:v1";

// ─── envelope builders ─────────────────────────────────────────────

/// v6.5.0 (CEG §8.1.12.7) — the `delegates_to` envelope binding a user
/// identity to its agent occurrence with a bounded scope **set**.
///
/// The `scope` is emitted as a JSON array (a set) — the shape
/// [`crate::federation::admission`]'s rule-3/4 walk already accepts for
/// set-containment. Passing the default
/// [`SELF_AT_LOGIN_DELEGATION_SCOPE`] yields the four §8.1.12.7 tokens;
/// a caller MAY narrow it (e.g. an agent that should not sub-delegate).
///
/// Wire shape (sorted-keys when canonicalized):
///
/// ```json
/// {
///   "agent_occurrence_key_id": "<agent occurrence key>",
///   "bilateral_pair_id": "<shared pair id>",
///   "dimension": "self:delegates_to:agent_occurrence",
///   "kind": "delegates_to",
///   "scope": ["act_on_behalf", "message_io", "network_presence", "sub_delegation"]
/// }
/// ```
pub fn delegates_to_agent_envelope(
    agent_occurrence_key_id: &str,
    bilateral_pair_id: &str,
    scope: &[&str],
) -> serde_json::Value {
    serde_json::json!({
        "kind": "delegates_to",
        "dimension": DIMENSION_DELEGATES_TO_AGENT,
        "agent_occurrence_key_id": agent_occurrence_key_id,
        "bilateral_pair_id": bilateral_pair_id,
        "scope": scope,
    })
}

/// v9.3.0 (CIRISPersist#249, CEG §3.2.1 / §11.10) — the **general**
/// `delegates_to` envelope: "I authorize `delegate_key_id` within
/// `scopes`", with an explicit `sub_delegation` deputization flag. This is
/// the builder the §249 Cut C emit ceremonies
/// ([`crate::Engine::grant_delegation`] and its specializations
/// `steward_bind` / `add_moderator`) stamp; the login-specific
/// [`delegates_to_agent_envelope`] is the §8.1.12.7 specialization (it
/// additionally carries `agent_occurrence_key_id` + `bilateral_pair_id`).
///
/// The `scope` is emitted as a JSON array (a set) — the exact shape the
/// [`crate::federation::admission`] duty walk's
/// `delegation_scope_grants` / `delegation_scope_set` accept for
/// set-containment + §11.10 `⊆`-parent attenuation. `sub_delegation` is a
/// top-level bool the §11.10 deputization gate
/// ([`crate::federation::admission`]'s `delegation_grants_sub_delegation`)
/// reads — a delegate WITHOUT it is a leaf (may exercise the duty, may not
/// deputize onward). An edge built here is therefore directly admissible
/// by `is_named_moderator` / `is_steward_bound` / `check_moderation_admission`.
///
/// Wire shape (sorted-keys when canonicalized):
///
/// ```json
/// {
///   "delegate_key_id": "<delegate key>",
///   "dimension": "self:delegates_to:v1",
///   "kind": "delegates_to",
///   "scope": ["moderate"],
///   "sub_delegation": false
/// }
/// ```
pub fn delegates_to_envelope(
    delegate_key_id: &str,
    scopes: &[String],
    sub_delegation: bool,
) -> serde_json::Value {
    serde_json::json!({
        "kind": "delegates_to",
        "dimension": DIMENSION_DELEGATES_TO,
        "delegate_key_id": delegate_key_id,
        "scope": scopes,
        "sub_delegation": sub_delegation,
    })
}

/// v13.2.0 (CIRISPersist#378, CC 3.2 rc2 single-owner) — the **owner-binding**
/// `delegates_to(user → node)` envelope: "I (user) am the single responsible
/// steward of `node`". This is the ONE `delegates_to` shape that is
/// single-valued (a node has at most one owner), distinct from the general
/// (multi-parent) grammar [`delegates_to_envelope`] builds.
///
/// v62.0.0 (BIND-1; CC rc22 462260c rule `owner-binding`) — the members it
/// states, and no others: the ownership
/// [`DIMENSION`](super::types::owner_binding::DIMENSION);
/// `delegation_purpose` = [`PURPOSE`](super::types::owner_binding::PURPOSE)
/// (`owner_binding`, the one spelling); `scope` = the caller's `infra:*`
/// tokens as a SET (CC 2.6.1.2: sorted, no repeat). It no longer states
/// `kind`, `delegate_key_id` or `sub_delegation` (not members of the rule;
/// the bound key is the statement's `sub`). The emitter adds `cohort_scope`
/// (always), `author`, `asserted_at`, and the term
/// (`delegation_valid_from` / `delegation_valid_until`, ms-time) where one is
/// stated; a caller adds the placement (`community_id` / `family_id`) or
/// `on_behalf_of` where it means one.
pub fn owner_binding_delegates_to_envelope(infra_scopes: &[String]) -> serde_json::Value {
    use super::types::owner_binding;
    serde_json::json!({
        "dimension": owner_binding::DIMENSION,
        "delegation_purpose": owner_binding::PURPOSE,
        "scope": scope_set(infra_scopes),
    })
}

/// v62.0.0 (BIND-1; CC 2.6.1.2) — `scopes` as a set: sorted by the bytewise
/// order of their deterministic encodings (so a shorter text first), without
/// repeats.
#[must_use]
pub fn scope_set(scopes: &[String]) -> Vec<String> {
    let set: std::collections::BTreeSet<&str> = scopes.iter().map(String::as_str).collect();
    let mut v: Vec<String> = set.into_iter().map(str::to_owned).collect();
    v.sort_by_cached_key(|s| {
        ciris_verify_core::cde::encode(&ciris_verify_core::cde::Value::Text(s.clone()))
    });
    v
}

/// v62.0.0 (KR-fix11; CC 3.2 "the first binding", CC 3.1.3.2: a serve seat's
/// owner binding is carried at `federation`) — **the owner binding's envelope
/// for a signer whose pen is elsewhere** (the operator's own person key, held
/// on hardware): exactly the members the software producer states
/// (`Engine::steward_bind(.., Some(owner_binding::PURPOSE))`:
/// [`owner_binding_delegates_to_envelope`] through `EnvelopeCore`, placed at
/// `cohort_scope: federation`). Hand it to
/// `Engine::statement_draft("delegates_to", &envelope, owner_iss,
/// owner_kid_hex, node_key_id, asserted_at_ms, None)`, or call
/// `Engine::owner_binding_draft`, which does. Both producers then state the
/// row through `emit::row_payload`.
///
/// `infra_scopes` is the CALLER's list (persist fixes none): `infra:*` tokens
/// only, e.g. `infra:serve`, `infra:network_presence`, `infra:attest`.
///
/// # Errors
/// `InvalidArgument`: no scope, or a token outside `infra:*`.
pub fn owner_binding_draft_envelope(
    _node_key_id: &str,
    infra_scopes: &[String],
) -> Result<serde_json::Value, super::Error> {
    let set: std::collections::HashSet<String> = infra_scopes.iter().cloned().collect();
    if infra_scopes.is_empty() || !super::admission::scopes_are_infra_only(&set) {
        return Err(super::Error::InvalidArgument(format!(
            "owner binding: its scope is infra:* tokens only, and at least one; got \
             {infra_scopes:?}"
        )));
    }
    let mut envelope = super::envelope::EnvelopeCore::from_value(
        owner_binding_delegates_to_envelope(infra_scopes),
    )?
    .to_value();
    if let Some(o) = envelope.as_object_mut() {
        o.insert(
            "cohort_scope".into(),
            serde_json::Value::String(super::types::cohort_scope::FEDERATION.to_owned()),
        );
        o.retain(|_, v| !v.is_null());
    }
    Ok(envelope)
}

/// v62.0.0 (KR-fix11) — **the self-check a ceremony tool runs on a signed
/// owner binding before it submits it** (pure: no store). The statement is a
/// `delegates_to` of the ownership family, `sub` = `node_key_id`, AUTHORED by
/// its signer (`author` = `iss` = `owner_iss`), on the owner-binding
/// dimension, placed at a scope the ownership family lists
/// ([`check_owner_binding_placement`]), and its `scope` is
/// `infra:*` only and carries every token of `required_scopes`.
///
/// It does not verify the signature (the door does) and does not know
/// whether the node has voiced it.
///
/// # Errors
/// `InvalidArgument` naming the first thing that is wrong.
pub fn check_owner_binding_statement(
    statement: &[u8],
    owner_iss: &str,
    node_key_id: &str,
    required_scopes: &[&str],
) -> Result<(), super::Error> {
    owner_binding_shape(statement, owner_iss, node_key_id, required_scopes)
        .map_err(|f| super::Error::InvalidArgument(format!("owner binding: {f}")))
}

/// v62.0.0 (KR-fix12) — **what is wrong with a signed owner binding**, by
/// name, so a ceremony tool can print which check failed
/// ([`OwnerBindingFault::token`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwnerBindingFault {
    /// The bytes are not a row statement.
    NotAStatement,
    /// Not a `delegates_to` of the ownership family on the owner-binding
    /// dimension.
    NotAnOwnerBinding(String),
    /// The signature does not verify under the owner's key (Verify's label:
    /// `bad_signature`, `kid_mismatch`, `malformed:…`, ...). A wrong key or a
    /// truncated signature from the signing step lands here.
    SignatureInvalid(String),
    /// The owner's key is not held, or not live at the statement's instant
    /// (the Engine form only).
    OwnerKeyNotLive(String),
    /// `iss` / `author` is not the expected owner.
    OwnerMismatch,
    /// The owner's key is not a person's (`user`): a `node` or `agent` key
    /// owns nothing, and the owner folds would ignore the row for ever.
    OwnerNotAPerson(String),
    /// `sub` is not the node.
    NodeMismatch,
    /// A `cohort_scope` (with its id member) the ownership family's placement
    /// row does not list (`manifests/family_placement.tsv`: self_collective,
    /// targeted_family, targeted_room, commons), or an id member the scope
    /// does not take or lacks.
    ScopeNotListed(String),
    /// A scope token outside `infra:*`, or no scope.
    ScopeNotInfra(String),
    /// A required scope is missing.
    ScopeMissing(String),
}

impl OwnerBindingFault {
    /// The fault's stable name.
    #[must_use]
    pub fn token(&self) -> &'static str {
        match self {
            Self::NotAStatement => "owner_binding_not_a_statement",
            Self::NotAnOwnerBinding(_) => "owner_binding_wrong_row",
            Self::SignatureInvalid(_) => "owner_binding_signature_invalid",
            Self::OwnerKeyNotLive(_) => "owner_binding_owner_key_not_live",
            Self::OwnerMismatch => "owner_binding_owner_mismatch",
            Self::OwnerNotAPerson(_) => super::admission::OWNER_BINDING_OWNER_NOT_A_PERSON,
            Self::NodeMismatch => "owner_binding_node_mismatch",
            Self::ScopeNotListed(_) => "owner_binding_scope_not_listed",
            Self::ScopeNotInfra(_) => "owner_binding_scope_not_infra",
            Self::ScopeMissing(_) => "owner_binding_scope_missing",
        }
    }
}

impl std::fmt::Display for OwnerBindingFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let detail = match self {
            Self::NotAStatement | Self::OwnerMismatch | Self::NodeMismatch => "",
            Self::NotAnOwnerBinding(d)
            | Self::SignatureInvalid(d)
            | Self::OwnerKeyNotLive(d)
            | Self::OwnerNotAPerson(d)
            | Self::ScopeNotListed(d)
            | Self::ScopeNotInfra(d)
            | Self::ScopeMissing(d) => d.as_str(),
        };
        if detail.is_empty() {
            f.write_str(self.token())
        } else {
            write!(f, "{}: {detail}", self.token())
        }
    }
}

/// Where an owner binding may sit (CC 3.1.1; `manifests/family_placement.tsv`,
/// the `ownership:{relation}:{target_kind}:{version}` row at CC
/// v1.0-rc23-pre12: `self_collective|targeted_family|targeted_room|commons`).
/// By the Kernel's placement of a stated scope that is `self`, `family`,
/// `community`, `affiliations`, `species`, `biosphere` and `federation`, each
/// with the id member CC 2.1 gives it: `family_id` on `family`, `community_id`
/// on `community` and `affiliations`, none on the rest. Anything else (no
/// scope, `addressed`, an unknown word, a missing or stray id) is refused.
///
/// # Errors
/// What is wrong, for the fault's detail.
pub fn check_owner_binding_placement(
    cohort_scope: Option<&str>,
    family_id: Option<&str>,
    community_id: Option<&str>,
) -> Result<(), String> {
    let id = |v: Option<&str>| v.is_some_and(|v| !v.is_empty());
    match (cohort_scope, id(family_id), id(community_id)) {
        (Some("self" | "species" | "biosphere" | "federation"), false, false)
        | (Some("family"), true, false)
        | (Some("community" | "affiliations"), false, true) => Ok(()),
        (Some(s @ ("self" | "species" | "biosphere" | "federation")), _, _) => {
            Err(format!("`{s}` takes no group id"))
        }
        (Some("family"), _, _) => Err("`family` takes exactly a `family_id`".into()),
        (Some("community" | "affiliations"), _, _) => {
            Err("`community` and `affiliations` take exactly a `community_id`".into())
        }
        (Some(other), _, _) => Err(format!(
            "`{other}` is not a scope the ownership family lists"
        )),
        (None, _, _) => Err("no `cohort_scope` is stated".into()),
    }
}

/// The shape checks of an owner binding (no key, no store).
fn owner_binding_shape(
    statement: &[u8],
    owner_iss: &str,
    node_key_id: &str,
    required_scopes: &[&str],
) -> Result<(), OwnerBindingFault> {
    use ciris_verify_core::cde::Value;
    use OwnerBindingFault as F;
    let (family, row_type) =
        super::edition2::emit::family_of_statement(statement).ok_or(F::NotAStatement)?;
    if row_type != super::types::attestation_type::DELEGATES_TO {
        return Err(F::NotAnOwnerBinding(format!(
            "row type {row_type:?}, not delegates_to"
        )));
    }
    if super::edition2::emit::family_of_dimension(super::types::owner_binding::DIMENSION).as_deref()
        != Some(family.as_str())
    {
        return Err(F::NotAnOwnerBinding(format!(
            "family {family:?} is not the ownership family"
        )));
    }
    let (protected, payload) =
        super::edition2::liveness::statement_parts(statement).ok_or(F::NotAStatement)?;
    let claim = |n: i64| {
        protected
            .get_int(15)
            .and_then(|c| c.get_int(n))
            .and_then(Value::as_text)
    };
    let text = |k: &str| payload.get_text(k).and_then(Value::as_text);
    if text("dimension") != Some(super::types::owner_binding::DIMENSION) {
        return Err(F::NotAnOwnerBinding(
            "its dimension is not the owner binding's".into(),
        ));
    }
    if claim(1) != Some(owner_iss) || text("author") != Some(owner_iss) {
        return Err(F::OwnerMismatch);
    }
    if claim(2) != Some(node_key_id) {
        return Err(F::NodeMismatch);
    }
    check_owner_binding_placement(
        text("cohort_scope"),
        text("family_id"),
        text("community_id"),
    )
    .map_err(F::ScopeNotListed)?;
    let scope: Vec<&str> = payload
        .get_text("scope")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_text).collect())
        .unwrap_or_default();
    if scope.is_empty() || scope.iter().any(|t| !t.starts_with("infra:")) {
        return Err(F::ScopeNotInfra(format!("{scope:?}")));
    }
    if let Some(missing) = required_scopes.iter().find(|t| !scope.contains(t)) {
        return Err(F::ScopeMissing((*missing).to_owned()));
    }
    Ok(())
}

/// An owner is a PERSON: its key record names `user`.
fn owner_is_a_person(identity_type: &str) -> Result<(), OwnerBindingFault> {
    use super::types::identity_type as it;
    if it::set_contains(identity_type, it::USER) {
        Ok(())
    } else {
        Err(OwnerBindingFault::OwnerNotAPerson(format!(
            "the owner's key is typed {identity_type:?}, not user"
        )))
    }
}

/// v61 (CIRISPersist#1126; CC 4.4.3.4.3.1, CC 3.3.5) — a partnership
/// half is a **`consent_record`** row: `subject_kind: "consent_record"`, the
/// `stance`, the singular `subject_key_id` naming the PARTNER (the agent
/// occurrence on the grant, the user identity on the accept), the shared
/// `bilateral_pair_id`, and the claim's own `asserted_at` in the CC 2.6.2
/// form. No `valid_until`: a PARTNERED pair has no expiry. `stance: "revoked"`
/// on the same dimension ends the partnership (a revoked `consent_record`
/// transits the local tier and never rests there, CC 10.1.3).
///
/// Wire shape (sorted-keys when canonicalized):
///
/// ```json
/// {
///   "asserted_at": "2026-11-01T12:00:00.000Z",
///   "bilateral_pair_id": "<shared pair id>",
///   "dimension": "consent:partnership_grant:v1",
///   "stance": "granted",
///   "subject_key_id": "<the partner>",
///   "subject_kind": "consent_record"
/// }
/// ```
///
/// Pre-v61 halves were bare `scores` (`kind`, `partner_occurrence_key_id`, no
/// `stance`); that shape is refused at admission
/// ([`PARTNERSHIP_SHAPE_RETIRED_REASON`]).
pub fn partnership_envelope(
    dimension: &str,
    partner_key_id: &str,
    bilateral_pair_id: &str,
    stance: &str,
    asserted_at: DateTime<Utc>,
) -> serde_json::Value {
    serde_json::json!({
        "dimension": dimension,
        "subject_kind": crate::federation::types::consent_record::SUBJECT_KIND,
        "stance": stance,
        "subject_key_id": partner_key_id,
        "bilateral_pair_id": bilateral_pair_id,
        "asserted_at": crate::federation::admission::render_signed_instant(asserted_at),
    })
}

/// v6.5.0 (CEG §8.1.12.7) — the user-side `consent:partnership_grant`
/// half: "I (user) partner with this agent occurrence", keyed by a shared
/// `bilateral_pair_id`. v61: a `consent_record`
/// ([`partnership_envelope`], `stance: granted`).
pub fn partnership_grant_envelope(
    partner_occurrence_key_id: &str,
    bilateral_pair_id: &str,
    asserted_at: DateTime<Utc>,
) -> serde_json::Value {
    partnership_envelope(
        DIMENSION_PARTNERSHIP_GRANT,
        partner_occurrence_key_id,
        bilateral_pair_id,
        crate::federation::types::consent_record::stance::GRANTED,
        asserted_at,
    )
}

/// v6.5.0 (CEG §8.1.12.7) — the agent-side `consent:partnership_accept`
/// half: "I (agent occurrence) accept the partnership offered under this
/// `bilateral_pair_id`"; the partner is the user identity. v61: a
/// `consent_record` ([`partnership_envelope`], `stance: granted`).
pub fn partnership_accept_envelope(
    partner_identity_key_id: &str,
    bilateral_pair_id: &str,
    asserted_at: DateTime<Utc>,
) -> serde_json::Value {
    partnership_envelope(
        DIMENSION_PARTNERSHIP_ACCEPT,
        partner_identity_key_id,
        bilateral_pair_id,
        crate::federation::types::consent_record::stance::GRANTED,
        asserted_at,
    )
}

/// v61 (CIRISPersist#1126) — the reason a pre-v61 bare-`scores`
/// partnership half carries at admission: a `consent:partnership_grant` /
/// `consent:partnership_accept` row that is not a `consent_record`.
pub const PARTNERSHIP_SHAPE_RETIRED_REASON: &str = "partnership_shape_retired";

/// v61 (CIRISPersist#1126, CC 4.4.3.4.3.1) — **a partnership half is a
/// `consent_record`.** A `scores` row on `consent:partnership_grant` or
/// `consent:partnership_accept` without `subject_kind: "consent_record"` is
/// the retired bare shape, refused at every door a row enters by (the
/// federation put and the local write). A `withdraws` or `recants` naming a
/// half's dimension is not a half and passes; the `consent_record` gate
/// ([`check_consent_record_admission`](crate::federation::admission::check_consent_record_admission))
/// then asks the record's own rules.
///
/// # Errors
/// [`Error::DimensionRejected`](crate::federation::Error::DimensionRejected)
/// with [`PARTNERSHIP_SHAPE_RETIRED_REASON`].
pub fn check_partnership_shape(
    attestation_type: &str,
    envelope: &serde_json::Value,
) -> Result<(), crate::federation::Error> {
    let Some(dimension) = crate::federation::admission::envelope_dimension(envelope) else {
        return Ok(());
    };
    let is_half = ["consent:partnership_grant:", "consent:partnership_accept:"]
        .iter()
        .any(|p| dimension.starts_with(p));
    if !is_half || attestation_type != crate::federation::types::attestation_type::SCORES {
        return Ok(());
    }
    if crate::federation::admission::envelope_subject_kind(envelope)
        == Some(crate::federation::types::consent_record::SUBJECT_KIND)
    {
        return Ok(());
    }
    Err(crate::federation::Error::DimensionRejected {
        dimension: dimension.to_owned(),
        reason: PARTNERSHIP_SHAPE_RETIRED_REASON,
    })
}

// ─── transport_destination (§5.6.8.8.1) ────────────────────────────

/// v13.9.0 (CIRISPersist#413, CC 3.3.6.2 / part_3 §1056, §1331) — the trust
/// provenance of a [`TransportDestination`] binding. The substrate ADMITS and
/// RECORDS the binding either way; the trust that the announced key actually
/// owns the destination is composed by the CONSUMER (routing prefers `Rooted`
/// over `Advisory`; content gates on trust — CC 6 N1), never a substrate verdict.
/// The AV-42 spoof (an adversary announcing a canonical `key_id` with its own
/// destination) is defeated by that routing-time PREFERENCE, not by refusing the
/// write.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BindingProvenance {
    /// The binding is backed by a federation-key-signed `identity_occurrence` /
    /// `root_binding` that verified the announced key against `federation_keys`
    /// (part_3 §1054) — **authoritative**. The back-compat default: pre-#413
    /// rows were all authoritative-by-assumption (canonical priming), so an
    /// untagged row reads as `Rooted`.
    #[default]
    Rooted,
    /// A self-consistent announce whose federation key is unknown / not-yet-
    /// rooted (part_3 §1056) — a **routing hint only, never an authorization**.
    Advisory,
}

impl BindingProvenance {
    /// Stable wire token (`"rooted"` / `"advisory"`) for the TEXT column.
    pub fn as_str(&self) -> &'static str {
        match self {
            BindingProvenance::Rooted => "rooted",
            BindingProvenance::Advisory => "advisory",
        }
    }
    /// Parse from the stored or enveloped token. An ABSENT token (NULL, a
    /// pre-#413 row) is the back-compat `Rooted`.
    ///
    /// # Errors
    ///
    /// v52.0.0 — a PRESENT token that is neither `"rooted"` nor `"advisory"`
    /// refuses by name. Until v52 it read as `Rooted`, so a signed transport
    /// destination whose envelope carried any unknown token was admitted as
    /// authoritative (malformed is a refusal, not absence).
    pub fn from_token(s: Option<&str>) -> Result<Self, crate::federation::Error> {
        match s {
            None | Some("rooted") => Ok(BindingProvenance::Rooted),
            Some("advisory") => Ok(BindingProvenance::Advisory),
            Some(other) => Err(crate::federation::Error::InvalidArgument(format!(
                "binding_provenance token {other:?} is neither \"rooted\" nor \"advisory\" \
                 — refused (an unknown token is malformed, never the authoritative default)"
            ))),
        }
    }
}

/// v6.5.0 (CIRISPersist#183, CEG §5.6.8.8.1) — one reachable network
/// address for one identity_occurrence (the "show up on the network"
/// reachability row). Backed by the `transport_destinations` table
/// (V078; route-table shape since V105).
///
/// v17.0.0 (CIRISPersist#443) — this is now a **superseding route table**:
/// the authoritative key is `(occurrence_key_id, transport_kind)` (one live
/// route per peer per transport), `destination` is payload, and supersession
/// is `(epoch, asserted_at)`-lexicographic (never last-physical-writer-wins).
/// A row written via the SIGNED replication path additionally stores its
/// detached signature container (see [`SignedTransportDestination`]); a
/// trusted-local write carries none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportDestination {
    /// The occurrence this address reaches — a
    /// `federation_keys.key_id` (the occurrence key bound via
    /// `put_identity_occurrence`).
    pub occurrence_key_id: String,
    /// Open vocab: `"reticulum"` / `"websocket"` / `"https"` /
    /// operator-defined.
    pub transport_kind: String,
    /// The reachable address (a Reticulum destination hash, a `wss://`
    /// URL, …).
    pub destination: String,
    /// When the address was (re)asserted. A signed member: serialized in the
    /// CC 2.6.2 form `.sssZ` (v61).
    #[serde(with = "crate::federation::admission::signed_instant_serde")]
    pub asserted_at: DateTime<Utc>,
    /// Advisory liveness — operators sweep stale destinations. `None`
    /// until first observed. NOT a lease.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_at: Option<DateTime<Utc>>,
    /// v13.5.0 (CIRISPersist#397) — the transport-tier **Ed25519 pubkey**,
    /// base64 (standard alphabet) of the 32 raw bytes. For `transport_kind:
    /// reticulum` this is the peer's RNS transport identity Ed25519 (the
    /// keyring-backed, edge-owned key, CIRISEdge#99) that pairs with the
    /// `destination` dest-hash to let any peer `prime_peer` an explicit-hash
    /// canonical that cannot announce (CIRISEdge#214). `None` for pre-#397
    /// rows and non-Reticulum kinds (websocket / https carry no RNS transport
    /// key). Distinct from the identity-tier Ed25519 — NOT derivable from it
    /// (§5.6.8.8.2 key-separation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_ed25519_pubkey_base64: Option<String>,
    /// v13.8.0 (CIRISPersist#411) — the transport-tier **X25519 (KEX) pubkey**,
    /// base64 (standard alphabet) of the 32 raw bytes: the FIRST 32 of the
    /// 64-byte Reticulum transport identity (`x25519(32) ‖ ed25519(32)`, whose
    /// `sha256[..16]` is the `destination` dest-hash). Replication SEALS
    /// envelopes to a peer with this key, so it MUST survive a restart — persist
    /// is the source of truth for rooted-peer transport state; the node/edge
    /// reloads it on boot (`list_all_transport_destinations`), never re-announces.
    /// `None` for pre-#411 rows and non-Reticulum kinds. **Key separation
    /// (§5.6.8.8.2):** this is the TRANSPORT-tier link key, distinct from the
    /// identity-tier content-encryption X25519 in `EncryptionPubkeys` — NOT
    /// derivable from it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_x25519_pubkey_base64: Option<String>,
    /// v13.9.0 (CIRISPersist#413, CC 3.3.6.2) — the binding's trust provenance:
    /// [`BindingProvenance::Rooted`] (federation-key-verified, authoritative) vs
    /// [`BindingProvenance::Advisory`] (self-consistent announce, routing-hint
    /// only). The substrate admits + records both; competing claims on one
    /// dest-hash (different `occurrence_key_id`s) all coexist — the AV-42 spoof
    /// is resolved by the consumer PREFERRING `Rooted` at routing time, never by
    /// a substrate reject. `#[serde(default)]` ⇒ pre-#413 records read as
    /// `Rooted` (their authoritative-by-assumption intent).
    #[serde(default)]
    pub binding_provenance: BindingProvenance,
    /// v17.0.0 (CIRISPersist#443) — the **durable monotonic supersession
    /// counter** (the edge-side `RootedPeer.epoch` finally has a durable
    /// home). Supersession is `(epoch, asserted_at)`-lexicographic: a put
    /// applies iff its `epoch` is strictly greater, or equal with a strictly
    /// newer `asserted_at` — so mesh convergence never rides wall clocks
    /// alone and a delayed/replayed frame carrying an older assertion can
    /// never clobber a newer binding. `#[serde(default)]` ⇒ pre-#443 records
    /// (and capsule peers built against an older wheel) read as epoch 0.
    #[serde(default)]
    pub epoch: u64,
    /// v17.0.0 (CIRISPersist#443) — the **replicated tombstone**: when set,
    /// the route is RETIRED. Retirement travels as a signed put with a higher
    /// `(epoch, asserted_at)`, so the monotonic guard keeps older gossip from
    /// resurrecting the route. Retired rows are EXCLUDED from the three
    /// `list_transport_destinations*` reads but INCLUDED in the signed
    /// replication read (tombstones must gossip).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::federation::admission::signed_instant_serde::option"
    )]
    pub retired_at: Option<DateTime<Utc>>,
}

/// v17.0.0 (CIRISPersist#443) — a **signed** transport-destination submission:
/// the route-plane mirror of
/// [`SignedIdentityOccurrence`](crate::federation::types::SignedIdentityOccurrence) /
/// [`SignedIdentityOccurrenceRevocation`](crate::federation::types::SignedIdentityOccurrenceRevocation).
///
/// Before this, the replication plane applied a BARE unsigned
/// [`TransportDestination`] through the plain local upsert — no signature and
/// no check that the delivering origin has authority over `occurrence_key_id`,
/// so any cohort node could overwrite the durable route (with an
/// attacker-chosen `binding_provenance: Rooted`) for any key_id — the
/// CIRISEdge#336 confused deputy. Now the replicated apply
/// ([`put_signed_transport_destination`](crate::federation::FederationDirectory::put_signed_transport_destination))
/// MUST carry a hybrid signature over the exact producer envelope, verified
/// against the PINNED federation pubkeys of `attesting_key_id` plus
/// `signer_acts_for` — a bare unsigned record on the replication path no
/// longer deserializes (breaking, intended; CIRISEdge#336 adopts).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignedTransportDestination {
    /// Persist's typed projection of the route row (what gets stored). Its
    /// members are parsed FROM [`Self::signed_envelope`]; the signature is
    /// verified over `signed_envelope`, not over this projection, so the §0.9
    /// member-presence discipline is preserved (persist never
    /// re-canonicalizes). `last_seen_at` is advisory liveness and is NOT
    /// signed material.
    pub transport_destination: TransportDestination,
    /// The claimed signer — a `federation_keys.key_id`. MUST be the route's
    /// own `occurrence_key_id` or a key bound as an occurrence of it
    /// (`signer_acts_for` — a peer cannot sign a victim's route with its own
    /// unrelated key).
    pub attesting_key_id: String,
    /// The EXACT route envelope the producer signed (signature container
    /// stripped), as received — the bytes the gate JCS-canonicalizes.
    /// Byte-exact by construction (never rebuilt from the typed projection).
    /// `binding_provenance` is read ONLY from here, never from an
    /// unauthenticated wire field.
    pub signed_envelope: serde_json::Value,
    /// The detached hybrid signature over `JCS(signed_envelope)` (Ed25519
    /// over the bytes; ML-DSA-65 over `bytes ‖ ed25519_sig`). Same container
    /// type as the occurrence/revocation planes — the producer is the same
    /// envelope-generic `produce_signed_identity_occurrence`.
    pub signature: crate::federation::types::RetiredPairSignature,
}

// ─── transit KEX pair (CC 3.3.6.2 rc8, CIRISPersist#1077) ───────────

/// v56.0.0 (CIRISPersist#1077, CC 3.3.6.2 at rc8 2a7ed97) — the
/// `signed_envelope` member carrying a relay's **transit KEX public key pair**
/// `{x25519, ml_kem_768}`: the static pair a non-member relay publishes for the
/// CC 5.3.3.5 E1 hop-by-hop hybrid key exchange. The construction (pattern,
/// labels, KDF, KATs) is CIRISVerify#309's; persist only stores, admits and
/// serves the pair.
///
/// Wire shape inside the signed envelope (sorted keys under JCS):
///
/// ```json
/// "transit_kex_pubkeys": {
///   "ml_kem_768_base64": "<base64 of exactly 1184 bytes>",
///   "x25519_base64": "<base64 of exactly 32 bytes>"
/// }
/// ```
///
/// **Envelope-only.** The pair is deliberately NOT a field of the typed
/// [`TransportDestination`] projection. Edge's route plane syncs by
/// `content_hash_of(SignedTransportDestination)` (the whole wrapper: the
/// projection plus the verbatim envelope), so a serialized projection field
/// would hash the same row differently on a v55 node and an upgraded one and
/// churn forever. With the pair only in the envelope, the wrapper's bytes are
/// identical across versions, and the pair is still hash-covered because the
/// envelope is. Read it with [`SignedTransportDestination::transit_kex_pair`].
pub const TRANSIT_KEX_PUBKEYS_MEMBER: &str = "transit_kex_pubkeys";
/// The x25519 member inside [`TRANSIT_KEX_PUBKEYS_MEMBER`] (standard base64).
pub const TRANSIT_KEX_X25519_MEMBER: &str = "x25519_base64";
/// The ML-KEM-768 member inside [`TRANSIT_KEX_PUBKEYS_MEMBER`] (standard base64).
pub const TRANSIT_KEX_ML_KEM_768_MEMBER: &str = "ml_kem_768_base64";
/// Exact raw length of the transit x25519 public key.
pub const TRANSIT_KEX_X25519_LEN: usize = 32;
/// Exact raw length of the transit ML-KEM-768 encapsulation key.
pub const TRANSIT_KEX_ML_KEM_768_LEN: usize = 1184;

/// v56.0.0 (CIRISPersist#1077) — a relay's decoded transit KEX public key pair,
/// as read from a signed transport-destination envelope by
/// [`SignedTransportDestination::transit_kex_pair`]. The lengths are carried in
/// the types, so a value of this struct is always a well-formed pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitKexPair {
    /// The static X25519 public key (32 raw bytes).
    pub x25519: [u8; TRANSIT_KEX_X25519_LEN],
    /// The static ML-KEM-768 encapsulation key (1184 raw bytes).
    pub ml_kem_768: Box<[u8; TRANSIT_KEX_ML_KEM_768_LEN]>,
}

impl TransitKexPair {
    /// v62.0.0 (ceremony gap 3, item 3; CC 3.3.6.2) — **the pair an X-Wing
    /// transit key carries**: X-Wing is `pk_M ‖ pk_X`, so its ML-KEM-768
    /// encapsulation key is bytes `0..1184` and its X25519 key bytes
    /// `1184..1216`. An edition-2 seat or bound node publishes only the
    /// X-Wing form (`transit_xwing_pubkey`); this is the same key, read as
    /// the two-member pair a hop key consumer takes.
    #[must_use]
    pub fn from_xwing(key: &XWingPublicKey) -> Self {
        let mut x25519 = [0u8; TRANSIT_KEX_X25519_LEN];
        x25519.copy_from_slice(key.x25519());
        let mut ml_kem_768 = Box::new([0u8; TRANSIT_KEX_ML_KEM_768_LEN]);
        ml_kem_768.copy_from_slice(key.ml_kem_768());
        Self { x25519, ml_kem_768 }
    }
}

/// v59.0.0 (CIRISPersist#1106, CIRISEdge) — why a transit pair fails
/// [`check_transit_kex_pair`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitKexRefusal {
    /// The transit X25519 is byte-equal to one of the other keys.
    X25519Reuse,
    /// The transit ML-KEM-768 encapsulation key is byte-equal to one of them.
    MlKem768Reuse,
}

impl TransitKexRefusal {
    /// The stable token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X25519Reuse => "transit_kex_x25519_reuse",
            Self::MlKem768Reuse => "transit_kex_ml_kem_768_reuse",
        }
    }
}

/// v59.0.0 (CIRISPersist#1106, CIRISEdge) — the keys a transit pair must be
/// separated from, in FOUR named groups (the groups
/// [`transit_kex_pair_for`] gathers), typed so a caller cannot mislabel one.
/// Each key is raw bytes (base64-decoded).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransitKexOtherKeys {
    /// (a) The node's federation signing keys: Ed25519 (32 bytes) and
    /// ML-DSA-65 (1952 bytes).
    pub federation_signing: Vec<Vec<u8>>,
    /// (b) The node's transport identity: Reticulum X25519 and Ed25519, from
    /// its occurrence binding and every live transport binding (including the
    /// row's own link keys).
    pub transport_identity: Vec<Vec<u8>>,
    /// (c) The occurrence's `encryption_pubkeys` (X25519, ML-KEM-768), where
    /// present.
    pub encryption: Vec<Vec<u8>>,
    /// (d) The federation signing keys of each identity the occurrence is
    /// bound under.
    pub bound_identity_signing: Vec<Vec<u8>>,
}

impl TransitKexOtherKeys {
    pub(crate) fn all(&self) -> impl Iterator<Item = &[u8]> {
        self.federation_signing
            .iter()
            .chain(&self.transport_identity)
            .chain(&self.encryption)
            .chain(&self.bound_identity_signing)
            .map(Vec::as_slice)
    }
}

/// v59.0.0 (CIRISPersist#1106, CIRISEdge; CC 3.3.6.2 key separation) —
/// **THE transit-pair separation rule, pure.** The pair's X25519 and
/// ML-KEM-768 keys must not be byte-equal to any key in `other_keys`. The
/// admission gate's in-row check, the resolver [`transit_kex_pair_for`] and the
/// genesis bundle's serve-node rows all call this, so the rule exists once.
///
/// # The `other_keys` contract ([`TransitKexOtherKeys`])
///
/// [`transit_kex_pair_for`] fills all four groups from the directory: (a) the
/// node's federation signing keys; (b) its transport identity from its
/// occurrence binding and every live transport binding; (c) the occurrence's
/// `encryption_pubkeys`; (d) the federation signing keys of each identity the
/// occurrence is bound under.
///
/// A caller holding only a node's `key_id`, its transport identity and its
/// federation key (CIRISEdge's offline emit and pairing pin) passes **(a) +
/// (b)**. Omitting (c) + (d) weakens only the CROSS-ROW half of the check
/// (reuse of a key published on another plane), which the stored check —
/// [`transit_kex_pair_for`] at use — closes. Keys of different lengths never
/// compare equal, so passing every key you hold is always safe.
///
/// # Errors
///
/// The first [`TransitKexRefusal`] found.
pub fn check_transit_kex_pair(
    pair: &TransitKexPair,
    other_keys: &TransitKexOtherKeys,
) -> Result<(), TransitKexRefusal> {
    for k in other_keys.all() {
        if k == &pair.x25519[..] {
            return Err(TransitKexRefusal::X25519Reuse);
        }
        if k == &pair.ml_kem_768[..] {
            return Err(TransitKexRefusal::MlKem768Reuse);
        }
    }
    Ok(())
}

/// v56.0.0 (CIRISPersist#1077) — THE one reading of the transit KEX pair from a
/// signed transport-destination envelope; the admission gate and the accessor
/// both call it, so what admits is what reads.
///
/// - member absent ⇒ `Ok(None)` (the v55 shape, unchanged);
/// - member present but not an object (including `null`) ⇒
///   [`malformed_row::ENVELOPE_MEMBER_INVALID`](crate::federation::malformed_row::ENVELOPE_MEMBER_INVALID);
/// - only one of the two members, or neither ⇒
///   [`malformed_row::TRANSIT_KEX_HALF_PAIR`](crate::federation::malformed_row::TRANSIT_KEX_HALF_PAIR);
/// - a member that is not a string or not standard base64 ⇒
///   `ENVELOPE_MEMBER_INVALID`;
/// - a member that decodes to anything but exactly 32 / 1184 bytes ⇒
///   [`malformed_row::TRANSIT_KEX_WRONG_LENGTH`](crate::federation::malformed_row::TRANSIT_KEX_WRONG_LENGTH).
///
/// Unknown members inside the pair object are tolerated, as unknown members of
/// the envelope are (the forward-compatible §0.9 member-presence parse).
///
/// # Errors
///
/// [`crate::federation::Error::MalformedRow`] on plane `transport_destination`,
/// with one of the reasons above.
pub fn transit_kex_pair_from_envelope(
    envelope: &serde_json::Value,
) -> Result<Option<TransitKexPair>, crate::federation::Error> {
    use crate::federation::{malformed_row, Error};
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    const PLANE: &str = "transport_destination";

    let Some(member) = envelope.get(TRANSIT_KEX_PUBKEYS_MEMBER) else {
        return Ok(None);
    };
    let Some(obj) = member.as_object() else {
        return Err(Error::malformed_row(
            PLANE,
            malformed_row::ENVELOPE_MEMBER_INVALID,
            format!(
                "signed transport_destination envelope `{TRANSIT_KEX_PUBKEYS_MEMBER}` must be an \
                 object {{{TRANSIT_KEX_X25519_MEMBER}, {TRANSIT_KEX_ML_KEM_768_MEMBER}}}, got \
                 {member}"
            ),
        ));
    };
    let (x, m) = match (
        obj.get(TRANSIT_KEX_X25519_MEMBER),
        obj.get(TRANSIT_KEX_ML_KEM_768_MEMBER),
    ) {
        (Some(x), Some(m)) => (x, m),
        (x, m) => {
            let missing = match (x, m) {
                (None, None) => {
                    format!(
                        "both `{TRANSIT_KEX_X25519_MEMBER}` and `{TRANSIT_KEX_ML_KEM_768_MEMBER}`"
                    )
                }
                (None, _) => format!("`{TRANSIT_KEX_X25519_MEMBER}`"),
                _ => format!("`{TRANSIT_KEX_ML_KEM_768_MEMBER}`"),
            };
            return Err(Error::malformed_row(
                PLANE,
                malformed_row::TRANSIT_KEX_HALF_PAIR,
                format!(
                    "signed transport_destination `{TRANSIT_KEX_PUBKEYS_MEMBER}` is missing \
                     {missing}: the transit KEX pair is both members or the member is absent \
                     (CC 3.3.6.2)"
                ),
            ));
        }
    };
    let decode = |label: &str, v: &serde_json::Value| -> Result<Vec<u8>, Error> {
        let s = v.as_str().ok_or_else(|| {
            Error::malformed_row(
                PLANE,
                malformed_row::ENVELOPE_MEMBER_INVALID,
                format!("`{TRANSIT_KEX_PUBKEYS_MEMBER}.{label}` must be a base64 string"),
            )
        })?;
        B64.decode(s).map_err(|e| {
            Error::malformed_row(
                PLANE,
                malformed_row::ENVELOPE_MEMBER_INVALID,
                format!("`{TRANSIT_KEX_PUBKEYS_MEMBER}.{label}` is not standard base64: {e}"),
            )
        })
    };
    // The exact-length rule IS the conversion into the fixed-size types: there
    // is no second check that could drift from it, and no panic path.
    let wrong_length = |label: &str, want: usize, got: usize| {
        Error::malformed_row(
            PLANE,
            malformed_row::TRANSIT_KEX_WRONG_LENGTH,
            format!(
                "`{TRANSIT_KEX_PUBKEYS_MEMBER}.{label}` must decode to exactly {want} bytes, \
                 got {got}"
            ),
        )
    };
    let x = decode(TRANSIT_KEX_X25519_MEMBER, x)?;
    let m = decode(TRANSIT_KEX_ML_KEM_768_MEMBER, m)?;
    let x25519 = <[u8; TRANSIT_KEX_X25519_LEN]>::try_from(x.as_slice())
        .map_err(|_| wrong_length(TRANSIT_KEX_X25519_MEMBER, TRANSIT_KEX_X25519_LEN, x.len()))?;
    let m_len = m.len();
    let ml_kem_768 = Box::<[u8; TRANSIT_KEX_ML_KEM_768_LEN]>::try_from(m.into_boxed_slice())
        .map_err(|_| {
            wrong_length(
                TRANSIT_KEX_ML_KEM_768_MEMBER,
                TRANSIT_KEX_ML_KEM_768_LEN,
                m_len,
            )
        })?;
    Ok(Some(TransitKexPair { x25519, ml_kem_768 }))
}

/// v56.0.0 (CIRISPersist#1077); v62.0.0 (CC rc20 3.3.6.2, #1274) — do two
/// signed envelopes carry the same ENVELOPE-ONLY key members (each absent, or
/// byte-equal JSON): `transit_kex_pubkeys`, `transit_xwing_pubkey` and
/// `onion_hop_xwing_pubkey`? The backends' `put_signed_transport_destination`
/// ask this before answering `Unchanged`: the keys are envelope-only, so an
/// equal typed projection at an equal `(epoch, asserted_at)` does not mean
/// equal content. A same-clock re-sign that changes any of them is a fork and
/// is `Refused`, never kept silently as the old key. (Was
/// `same_transit_kex_member`, which compared the pair alone.)
#[must_use]
pub fn same_envelope_key_members(a: &serde_json::Value, b: &serde_json::Value) -> bool {
    ENVELOPE_KEY_MEMBERS.iter().all(|m| a.get(m) == b.get(m))
}

/// v62.0.0 — every envelope-only key member of a transport destination.
pub const ENVELOPE_KEY_MEMBERS: [&str; 3] = [
    TRANSIT_KEX_PUBKEYS_MEMBER,
    TRANSIT_XWING_PUBKEY_MEMBER,
    ONION_HOP_XWING_PUBKEY_MEMBER,
];

// ─── X-Wing transport keys (CC rc20 3.3.6.2 / 5.3.3.10 / 5.4.6) ─────────

/// v62.0.0 (CC rc20 3.3.6.2, CIRISPersist#1274) — the relay's **X-Wing transit
/// public key**, beside the earlier-form [`TRANSIT_KEX_PUBKEYS_MEMBER`] pair:
/// "exactly 1216 bytes, the X-Wing public key `pk_M ‖ pk_X`, the ML-KEM-768
/// encapsulation key of 1184 bytes then the X25519 key of 32 bytes." On
/// today's JSON wire it is the standard base64 of those bytes. Envelope-only,
/// like the pair. Read it with [`SignedTransportDestination::transit_xwing_pubkey`];
/// resolve a peer's with [`transit_xwing_pubkey_for`], which applies the
/// seated-serve-node rule.
pub const TRANSIT_XWING_PUBKEY_MEMBER: &str = "transit_xwing_pubkey";
/// v62.0.0 (CC rc20 3.3.6.2 "The onion hop key", CC 5.4.6) — the node's static
/// **X-Wing onion hop public key**, 1216 bytes, standard base64 on the JSON
/// wire. It replaces the earlier form's two-member `onion_hop_pubkeys` (CC
/// 8.11.20), which persist never read, admitted or served (CIRISPersist#1181
/// was open; CIRISEdge's hop tier ran on the transit-pair stand-in), so there
/// is no stored old form to keep reading. Envelope-only: "It lives in the
/// signed envelope only, never in a typed column".
pub const ONION_HOP_XWING_PUBKEY_MEMBER: &str = "onion_hop_xwing_pubkey";
/// v62.0.0 (CC 3.3.6.1, ruled 2026-11-30) — a device occurrence's room-binding
/// X-Wing key (1216 bytes: ML-KEM-768, then X25519), present where the
/// identity makes bindings in private rooms. An invitation is sealed to it.
pub const ROOM_BINDING_XWING_PUBKEY_MEMBER: &str = "room_binding_xwing_pubkey";
/// The X-Wing public key's exact raw length (`pk_M ‖ pk_X`).
pub const XWING_PUBKEY_LEN: usize = 1216;
/// Bytes `0..1184` of an X-Wing public key: the ML-KEM-768 encapsulation key.
pub const XWING_ML_KEM_768_LEN: usize = 1184;
/// Bytes `1184..1216` of an X-Wing public key: the X25519 key.
pub const XWING_X25519_LEN: usize = 32;

/// v62.0.0 — a decoded X-Wing public key; the length is in the type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XWingPublicKey(Box<[u8; XWING_PUBKEY_LEN]>);

impl XWingPublicKey {
    /// From exactly 1216 raw bytes; `None` for any other length.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        Box::<[u8; XWING_PUBKEY_LEN]>::try_from(bytes.to_vec().into_boxed_slice())
            .ok()
            .map(Self)
    }
    /// The whole key, `pk_M ‖ pk_X`.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; XWING_PUBKEY_LEN] {
        &self.0
    }
    /// `pk_M`, bytes `0..1184`.
    #[must_use]
    pub fn ml_kem_768(&self) -> &[u8] {
        &self.0[..XWING_ML_KEM_768_LEN]
    }
    /// `pk_X`, bytes `1184..1216`.
    #[must_use]
    pub fn x25519(&self) -> &[u8] {
        &self.0[XWING_ML_KEM_768_LEN..]
    }
}

/// v62.0.0 — THE one reading of an X-Wing member (`member` is
/// [`TRANSIT_XWING_PUBKEY_MEMBER`] or [`ONION_HOP_XWING_PUBKEY_MEMBER`]) from a
/// signed transport-destination envelope; admission and the accessors both
/// call it.
///
/// - absent ⇒ `Ok(None)`;
/// - not a string (an explicit `null` included), or not standard base64 ⇒
///   [`malformed_row::ENVELOPE_MEMBER_INVALID`](crate::federation::malformed_row::ENVELOPE_MEMBER_INVALID);
/// - anything but exactly 1216 bytes ⇒
///   [`malformed_row::XWING_PUBKEY_WRONG_LENGTH`](crate::federation::malformed_row::XWING_PUBKEY_WRONG_LENGTH).
///
/// # Errors
///
/// [`crate::federation::Error::MalformedRow`] on plane `transport_destination`.
pub fn xwing_pubkey_from_envelope(
    envelope: &serde_json::Value,
    member: &'static str,
) -> Result<Option<XWingPublicKey>, crate::federation::Error> {
    use crate::federation::{malformed_row, Error};
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    const PLANE: &str = "transport_destination";
    let Some(v) = envelope.get(member) else {
        return Ok(None);
    };
    let s = v.as_str().ok_or_else(|| {
        Error::malformed_row(
            PLANE,
            malformed_row::ENVELOPE_MEMBER_INVALID,
            format!("`{member}` must be a standard-base64 string (CC 3.3.6.2), got {v}"),
        )
    })?;
    let raw = B64.decode(s).map_err(|e| {
        Error::malformed_row(
            PLANE,
            malformed_row::ENVELOPE_MEMBER_INVALID,
            format!("`{member}` is not standard base64: {e}"),
        )
    })?;
    XWingPublicKey::from_bytes(&raw).map(Some).ok_or_else(|| {
        Error::malformed_row(
            PLANE,
            malformed_row::XWING_PUBKEY_WRONG_LENGTH,
            format!(
                "`{member}` must decode to exactly {XWING_PUBKEY_LEN} bytes (pk_M 1184 ‖ pk_X 32, \
                 CC 3.3.6.2), got {}",
                raw.len()
            ),
        )
    })
}

/// v62.0.0 — which X-Wing key a reuse check is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XWingKeyRole {
    /// [`TRANSIT_XWING_PUBKEY_MEMBER`].
    Transit,
    /// [`ONION_HOP_XWING_PUBKEY_MEMBER`].
    OnionHop,
    /// [`ROOM_BINDING_XWING_PUBKEY_MEMBER`].
    RoomBinding,
}

/// v62.0.0 (CC rc20 3.3.6.2) — why an X-Wing key fails the per-half reuse
/// rule. "The reuse refusals read the key's halves, bytes 0..1184 and bytes
/// 1184..1216."
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XWingReuseRefusal {
    /// The transit key's ML-KEM-768 half is another key on the row.
    TransitMlKem768Reuse,
    /// The transit key's X25519 half is another key on the row.
    TransitX25519Reuse,
    /// The hop key's ML-KEM-768 half is another key on the row.
    OnionHopMlKem768Reuse,
    /// The hop key's X25519 half is another key on the row.
    OnionHopX25519Reuse,
    /// The room-binding key's ML-KEM-768 half is another key on the row.
    RoomBindingMlKem768Reuse,
    /// The room-binding key's X25519 half is another key on the row.
    RoomBindingX25519Reuse,
}

impl XWingReuseRefusal {
    /// The stable token (the [`crate::federation::malformed_row`] reason).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        use crate::federation::malformed_row as mr;
        match self {
            Self::TransitMlKem768Reuse => mr::TRANSIT_XWING_ML_KEM_768_REUSE,
            Self::TransitX25519Reuse => mr::TRANSIT_XWING_X25519_REUSE,
            Self::OnionHopMlKem768Reuse => mr::ONION_HOP_ML_KEM_768_REUSE,
            Self::OnionHopX25519Reuse => mr::ONION_HOP_X25519_REUSE,
            Self::RoomBindingMlKem768Reuse => mr::ROOM_BINDING_ML_KEM_768_REUSE,
            Self::RoomBindingX25519Reuse => mr::ROOM_BINDING_X25519_REUSE,
        }
    }
}

/// v62.0.0 (CC rc20 3.3.6.2) — **the per-half reuse rule, pure.** Each half of
/// `key` (`0..1184`, `1184..1216`) must not be byte-equal to any of `others`
/// (raw keys, and halves of other X-Wing keys, as the caller gathers them).
/// The ML-KEM half is checked first.
///
/// # Errors
///
/// The first [`XWingReuseRefusal`] found.
pub fn check_xwing_halves<'a>(
    role: XWingKeyRole,
    key: &XWingPublicKey,
    others: impl IntoIterator<Item = &'a [u8]>,
) -> Result<(), XWingReuseRefusal> {
    let (m, x) = match role {
        XWingKeyRole::Transit => (
            XWingReuseRefusal::TransitMlKem768Reuse,
            XWingReuseRefusal::TransitX25519Reuse,
        ),
        XWingKeyRole::OnionHop => (
            XWingReuseRefusal::OnionHopMlKem768Reuse,
            XWingReuseRefusal::OnionHopX25519Reuse,
        ),
        XWingKeyRole::RoomBinding => (
            XWingReuseRefusal::RoomBindingMlKem768Reuse,
            XWingReuseRefusal::RoomBindingX25519Reuse,
        ),
    };
    let others: Vec<&[u8]> = others.into_iter().collect();
    if others.iter().any(|k| *k == key.ml_kem_768()) {
        return Err(m);
    }
    if others.iter().any(|k| *k == key.x25519()) {
        return Err(x);
    }
    Ok(())
}

impl SignedTransportDestination {
    /// v56.0.0 (CIRISPersist#1077, CC 3.3.6.2 rc8) — this binding's transit KEX
    /// pair, read from [`Self::signed_envelope`] by
    /// [`transit_kex_pair_from_envelope`] (exact 32 / 1184-byte lengths, both
    /// members or neither). `Ok(None)` is a binding that publishes no pair; per
    /// CC 3.3.6.2 such a node **cannot relay**.
    ///
    /// **Consumer rule:** for per-peer resolution call
    /// [`transit_kex_pair_for`] (CIRISPersist#1078), not this raw read: it
    /// takes the pair only from a live [`BindingProvenance::Rooted`] binding
    /// and returns `None` when the pair reuses any key on the node's current
    /// occurrence. This accessor reads one row's envelope, nothing more. A row
    /// read back from persist has already passed admission, so this only errs
    /// on a value built outside persist.
    ///
    /// # Errors
    ///
    /// [`crate::federation::Error::MalformedRow`] on plane
    /// `transport_destination` (`transit_kex_half_pair`,
    /// `transit_kex_wrong_length`, `envelope_member_invalid`).
    pub fn transit_kex_pair(&self) -> Result<Option<TransitKexPair>, crate::federation::Error> {
        transit_kex_pair_from_envelope(&self.signed_envelope)
    }

    /// v62.0.0 (CC rc20 3.3.6.2, #1274) — this row's `transit_xwing_pubkey`,
    /// as signed (one row's envelope, nothing more).
    ///
    /// **Consumer rule:** this raw read does NOT say the key is LIVE. A seated
    /// serve node's X-Wing transit key is live only when an admitted
    /// `transport:canonical_rebind` carries exactly this row; resolve a peer's
    /// key with [`transit_xwing_pubkey_for`], never with this.
    ///
    /// # Errors
    ///
    /// As [`xwing_pubkey_from_envelope`].
    pub fn transit_xwing_pubkey(&self) -> Result<Option<XWingPublicKey>, crate::federation::Error> {
        xwing_pubkey_from_envelope(&self.signed_envelope, TRANSIT_XWING_PUBKEY_MEMBER)
    }

    /// v62.0.0 (CC rc20 3.3.6.2, CC 5.4.6) — this row's
    /// `onion_hop_xwing_pubkey`, as signed.
    ///
    /// # Errors
    ///
    /// As [`xwing_pubkey_from_envelope`].
    pub fn onion_hop_xwing_pubkey(
        &self,
    ) -> Result<Option<XWingPublicKey>, crate::federation::Error> {
        xwing_pubkey_from_envelope(&self.signed_envelope, ONION_HOP_XWING_PUBKEY_MEMBER)
    }

    /// v56.0.0 (CIRISPersist#1077) — the binding's trust provenance, read from
    /// the stored typed projection (which admission proved equal to the signed
    /// envelope's token).
    #[must_use]
    pub fn binding_provenance(&self) -> BindingProvenance {
        self.transport_destination.binding_provenance
    }

    /// v56.0.0 (CIRISPersist#1077) — [`Self::transit_kex_pair`] for a
    /// [`BindingProvenance::Rooted`] binding, `Ok(None)` for an `Advisory`
    /// one (a routing hint never supplies a hop key). The read a relay
    /// resolver should use.
    ///
    /// # Errors
    ///
    /// As [`Self::transit_kex_pair`].
    pub fn rooted_transit_kex_pair(
        &self,
    ) -> Result<Option<TransitKexPair>, crate::federation::Error> {
        match self.binding_provenance() {
            BindingProvenance::Rooted => self.transit_kex_pair(),
            BindingProvenance::Advisory => Ok(None),
        }
    }
}

/// v62.0.0 (#1274) — every key on the node's current occurrence that a
/// transport key must be separated from at use (the four
/// [`TransitKexOtherKeys`] groups), shared by [`transit_kex_pair_for`] and
/// [`transit_xwing_pubkey_for`] so the cross-row rule exists once.
pub(crate) async fn other_keys_of<D: crate::federation::FederationDirectory + ?Sized>(
    dir: &D,
    occurrence_key_id: &str,
    live: &[&SignedTransportDestination],
) -> Result<TransitKexOtherKeys, crate::federation::Error> {
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    let dec = |b64: Option<&str>| b64.and_then(|s| B64.decode(s).ok());
    let mut others = TransitKexOtherKeys::default();
    for b in live {
        let td = &b.transport_destination;
        others
            .transport_identity
            .extend(dec(td.transport_x25519_pubkey_base64.as_deref()));
        others
            .transport_identity
            .extend(dec(td.transport_ed25519_pubkey_base64.as_deref()));
    }
    let occurrences = dir
        .list_identity_occurrences_by_occurrence_key(occurrence_key_id)
        .await?;
    let mut bound: Vec<String> = Vec::new();
    for o in &occurrences {
        if let Some(k) = &o.encryption_pubkeys {
            others.encryption.extend(dec(Some(&k.x25519_base64)));
            others.encryption.extend(dec(Some(&k.ml_kem_768_base64)));
        }
        if let Some(t) = &o.transport_binding {
            others
                .transport_identity
                .extend(dec(Some(&t.reticulum_x25519_pubkey_base64)));
            others
                .transport_identity
                .extend(dec(Some(&t.reticulum_ed25519_pubkey_base64)));
        }
        bound.push(o.identity_key_id.clone());
    }
    if let Some(k) = dir.lookup_public_key(occurrence_key_id).await? {
        others
            .federation_signing
            .extend(dec(Some(&k.pubkey_ed25519_base64)));
        others
            .federation_signing
            .extend(dec(k.pubkey_ml_dsa_65_base64.as_deref()));
    }
    bound.sort();
    bound.dedup();
    for id in bound.iter().filter(|id| *id != occurrence_key_id) {
        if let Some(k) = dir.lookup_public_key(id).await? {
            others
                .bound_identity_signing
                .extend(dec(Some(&k.pubkey_ed25519_base64)));
            others
                .bound_identity_signing
                .extend(dec(k.pubkey_ml_dsa_65_base64.as_deref()));
        }
    }
    Ok(others)
}

/// v17.0.0 (CIRISPersist#443) — outcome of a
/// [`put_signed_transport_destination`](crate::federation::FederationDirectory::put_signed_transport_destination)
/// monotonic apply. Modeled on
/// [`ReplicatedKeyOutcome`](crate::federation::register::ReplicatedKeyOutcome)
/// (a sibling, not a reuse: the Key plane's `Upgraded` transition has no
/// route-table analog, and route refusals carry a reason). Serde tokens are
/// snake_case, so the wire shape mirrors the Key plane's.
///
/// A `Refused` is a *policy* outcome, not an error: the anti-entropy route
/// plane receives unsolicited records, so "this record is not admitted
/// against the current row" resolves to `Refused` (fail-closed,
/// deterministic, safe to re-offer) rather than aborting the apply loop.
/// Signature/authority failures still surface as `Err` — they mean the
/// record itself is inadmissible, not merely stale.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportDestinationApplyOutcome {
    /// No row existed for `(occurrence_key_id, transport_kind)` — inserted.
    Inserted,
    /// The existing row was replaced: the incoming `(epoch, asserted_at)` is
    /// strictly greater (lexicographic). Retirement (a tombstone put) also
    /// lands here.
    Superseded,
    /// The row already carries this exact typed content — idempotent no-op.
    Unchanged,
    /// NOT applied: the incoming `(epoch, asserted_at)` is older, or equal
    /// with different content (a same-clock fork — fail-closed). The existing
    /// row is untouched; the record is safe to re-offer.
    Refused {
        /// Why the record was not admitted against the current row.
        reason: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    /// v59.0.0 (CIRISPersist#1106) — the pure separation rule: a pair that
    /// reuses none of the other keys passes; one whose X25519 or ML-KEM-768
    /// equals a supplied key is refused with that half's token; keys of other
    /// lengths never collide.
    #[test]
    fn check_transit_kex_pair_refuses_a_reused_key_1106() {
        let pair = TransitKexPair {
            x25519: [7u8; TRANSIT_KEX_X25519_LEN],
            ml_kem_768: Box::new([9u8; TRANSIT_KEX_ML_KEM_768_LEN]),
        };
        let fed = TransitKexOtherKeys {
            federation_signing: vec![vec![1u8; 32], vec![2u8; 1952]],
            ..Default::default()
        };
        assert_eq!(check_transit_kex_pair(&pair, &fed), Ok(()));
        // Each of the four groups is consulted.
        for group in 0..4 {
            let mut k = fed.clone();
            let reused = vec![7u8; 32];
            match group {
                0 => k.federation_signing.push(reused),
                1 => k.transport_identity.push(reused),
                2 => k.encryption.push(reused),
                _ => k.bound_identity_signing.push(reused),
            }
            assert_eq!(
                check_transit_kex_pair(&pair, &k),
                Err(TransitKexRefusal::X25519Reuse),
                "group {group}"
            );
        }
        let mut k = fed.clone();
        k.encryption.push(vec![9u8; TRANSIT_KEX_ML_KEM_768_LEN]);
        assert_eq!(
            check_transit_kex_pair(&pair, &k),
            Err(TransitKexRefusal::MlKem768Reuse)
        );
        assert_eq!(
            TransitKexRefusal::X25519Reuse.as_str(),
            "transit_kex_x25519_reuse"
        );
        assert_eq!(
            check_transit_kex_pair(&pair, &TransitKexOtherKeys::default()),
            Ok(())
        );
    }

    /// v13.9.0 (CIRISPersist#413) — `BindingProvenance` back-compat: an untagged
    /// (pre-#413, NULL) row reads as `Rooted` (its authoritative-by-assumption
    /// intent); tokens round-trip. **I279** (v52.0.0): an unknown PRESENT token
    /// refuses; until v52 it read as `Rooted`, the fail-open this pins.
    #[test]
    fn binding_provenance_token_back_compat() {
        assert_eq!(BindingProvenance::default(), BindingProvenance::Rooted);
        assert_eq!(
            BindingProvenance::from_token(None).unwrap(),
            BindingProvenance::Rooted
        );
        assert_eq!(
            BindingProvenance::from_token(Some("advisory")).unwrap(),
            BindingProvenance::Advisory
        );
        assert_eq!(
            BindingProvenance::from_token(Some("rooted")).unwrap(),
            BindingProvenance::Rooted
        );
        for bad in ["nonsense", "Rooted", "ROOTED", ""] {
            assert!(
                matches!(
                    BindingProvenance::from_token(Some(bad)),
                    Err(crate::federation::Error::InvalidArgument(_))
                ),
                "I279: {bad:?} must refuse, never read as Rooted"
            );
        }
        assert_eq!(BindingProvenance::Rooted.as_str(), "rooted");
        assert_eq!(BindingProvenance::Advisory.as_str(), "advisory");
    }

    #[test]
    fn delegation_envelope_carries_full_scope_set_and_dimension() {
        let env =
            delegates_to_agent_envelope("agent-occ", "pair-1", &SELF_AT_LOGIN_DELEGATION_SCOPE);
        assert_eq!(env["dimension"], DIMENSION_DELEGATES_TO_AGENT);
        let scope = env["scope"].as_array().unwrap();
        assert_eq!(scope.len(), 4);
        assert!(scope.iter().any(|v| v == SCOPE_ACT_ON_BEHALF));
        assert!(scope.iter().any(|v| v == SCOPE_SUB_DELEGATION));
    }

    #[test]
    fn general_delegates_to_envelope_admissible_shape() {
        // #249 Cut C — the general builder emits `scope` as an array-set +
        // a top-level `sub_delegation` bool, the exact shape the §11.10 duty
        // walk's containment + deputization checks read.
        let env = delegates_to_envelope(
            "delegate-key",
            &["moderate".to_string(), "review".to_string()],
            true,
        );
        assert_eq!(env["kind"], "delegates_to");
        assert_eq!(env["dimension"], DIMENSION_DELEGATES_TO);
        assert_eq!(env["delegate_key_id"], "delegate-key");
        assert_eq!(env["sub_delegation"], true);
        let scope = env["scope"].as_array().unwrap();
        assert!(scope.iter().any(|v| v == "moderate"));
        assert!(scope.iter().any(|v| v == "review"));
    }

    #[test]
    fn owner_binding_envelope_carries_ownership_dimension_and_purpose() {
        // #378 (CC 3.2 rc2) — the owner-binding specialization stamps the
        // ownership dimension + producer-side purpose marker (what owner_of
        // keys on), sub_delegation always false.
        use super::super::types::owner_binding;
        // v62.0.0 (BIND-1) — the rule's members only, the scope a sorted set.
        let env = owner_binding_delegates_to_envelope(&[
            "infra:serve".to_string(),
            "infra:network_presence".to_string(),
            "infra:serve".to_string(),
        ]);
        assert_eq!(env["dimension"], owner_binding::DIMENSION);
        assert_eq!(env["delegation_purpose"], "owner_binding");
        for gone in ["kind", "delegate_key_id", "sub_delegation"] {
            assert!(env.get(gone).is_none(), "BIND-1: {gone} is not a member");
        }
        // CDE order is by the ENCODED bytes, so the shorter text sorts
        // first (its length is in the head byte).
        assert_eq!(
            env["scope"],
            serde_json::json!(["infra:serve", "infra:network_presence"]),
            "BIND-1: a set in CDE order, no repeat"
        );
    }

    #[test]
    fn partnership_pair_shares_bilateral_id() {
        let at = chrono::Utc::now();
        let g = partnership_grant_envelope("agent-occ", "pair-7", at);
        let a = partnership_accept_envelope("user-occ", "pair-7", at);
        assert_eq!(g["bilateral_pair_id"], a["bilateral_pair_id"]);
        assert_eq!(g["dimension"], DIMENSION_PARTNERSHIP_GRANT);
        assert_eq!(a["dimension"], DIMENSION_PARTNERSHIP_ACCEPT);
    }

    /// v61 (CIRISPersist#1126, CC 4.4.3.4.3.1) — the two halves are
    /// `consent_record` rows with exactly the pinned member set: the six
    /// envelope members (the row's type and attester ride its `row` mirror),
    /// the partner in the singular `subject_key_id`, no `valid_until`.
    #[test]
    fn partnership_halves_are_consent_records_1126() {
        let at = chrono::DateTime::parse_from_rfc3339("2026-11-01T12:00:00.123456Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let g = partnership_grant_envelope("agent-occ", "pair-7", at);
        let keys: Vec<&str> = g.as_object().unwrap().keys().map(String::as_str).collect();
        let mut keys = keys;
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "asserted_at",
                "bilateral_pair_id",
                "dimension",
                "stance",
                "subject_key_id",
                "subject_kind"
            ]
        );
        assert_eq!(g["subject_kind"], "consent_record");
        assert_eq!(g["stance"], "granted");
        assert_eq!(g["subject_key_id"], "agent-occ");
        assert_eq!(g["asserted_at"], "2026-11-01T12:00:00.123Z");
        let a = partnership_accept_envelope("user-occ", "pair-7", at);
        assert_eq!(a["subject_key_id"], "user-occ");
        assert!(
            crate::federation::admission::check_consent_record_admission(
                crate::federation::types::attestation_type::SCORES,
                &g,
                crate::federation::types::attestation_tier::LOCAL,
            )
            .is_ok()
        );
        assert!(
            check_partnership_shape(crate::federation::types::attestation_type::SCORES, &g).is_ok()
        );
    }

    /// v61 (CIRISPersist#1126) — the pre-v61 bare `scores` half is refused
    /// `partnership_shape_retired`; a retraction naming the dimension, and any
    /// other dimension, pass.
    #[test]
    fn the_bare_partnership_shape_is_refused_1126() {
        use crate::federation::types::attestation_type::{SCORES, WITHDRAWS};
        for dim in [DIMENSION_PARTNERSHIP_GRANT, DIMENSION_PARTNERSHIP_ACCEPT] {
            let bare = serde_json::json!({
                "kind": "partnership_grant",
                "dimension": dim,
                "partner_occurrence_key_id": "agent-occ",
                "bilateral_pair_id": "pair-7",
            });
            assert!(matches!(
                check_partnership_shape(SCORES, &bare),
                Err(crate::federation::Error::DimensionRejected { reason, .. })
                    if reason == PARTNERSHIP_SHAPE_RETIRED_REASON
            ));
            assert!(check_partnership_shape(WITHDRAWS, &bare).is_ok());
        }
        let other = serde_json::json!({ "dimension": "consent:state:granted:v1" });
        assert!(check_partnership_shape(SCORES, &other).is_ok());
        assert!(crate::federation::admission::dimension_rejected_reason::ALL
            .contains(&PARTNERSHIP_SHAPE_RETIRED_REASON));
    }

    /// v17.0.0 (#443) — a BARE unsigned `TransportDestination` payload does
    /// NOT deserialize as a `SignedTransportDestination`: the replication
    /// path's structural refusal of the pre-#443 confused-deputy wire shape
    /// (a peer can no longer push an unauthenticated route). Also: the #443
    /// fields are serde-defaulted, so a pre-#443 record (no epoch /
    /// retired_at) still decodes — capsule ABI back-compat.
    #[test]
    fn bare_unsigned_transport_destination_refused_on_signed_plane() {
        let bare = serde_json::json!({
            "occurrence_key_id": "occ-1",
            "transport_kind": "reticulum",
            "destination": "d1",
            "asserted_at": "2026-06-10T00:00:00Z",
            "binding_provenance": "rooted",
        });
        // Pre-#443 back-compat: the bare TYPED row still decodes, epoch 0, live.
        let td: TransportDestination = serde_json::from_value(bare.clone()).unwrap();
        assert_eq!(td.epoch, 0);
        assert!(td.retired_at.is_none());
        // ...but it is NOT admissible as a signed record (missing container).
        assert!(
            serde_json::from_value::<SignedTransportDestination>(bare).is_err(),
            "a bare unsigned route must not deserialize as SignedTransportDestination"
        );
    }
}
