//! `CompleteTrace` + `TraceComponent` (TRACE_WIRE_FORMAT.md §3 + §4).
//!
//! Mission alignment (MISSION.md §2 — `schema/`): typed envelope, typed
//! accessors over `data`. The `data` blob is opaque JSONB at storage
//! time; reasoning over it without a typed accessor would be the
//! anti-pattern.

use serde::{Deserialize, Serialize};

use super::events::{AuditAnchor, ComponentType, CostSummary, LlmCallSummary, ReasoningEventType};
use super::version::SchemaVersion;
use super::Error;

/// One element of `CompleteTrace.components` (TRACE_WIRE_FORMAT.md §4).
///
/// `data` is retained as a typed JSON object (`serde_json::Map`) for
/// JSONB persistence — the wire-format spec explicitly says the lens
/// stores the agent's `data` dict verbatim
/// (`context/lens_027_trace_events.sql` line 26: `payload JSONB NOT
/// NULL -- the component.data dict`).
///
/// Typed access into `data` goes through the helpers below; raw
/// `data` access is intentionally allowed for the JSONB write path.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TraceComponent {
    /// Logical category of the component (observation / rationale /
    /// conscience / etc.).
    pub component_type: ComponentType,
    /// Specific event-type discriminant within that category.
    pub event_type: ReasoningEventType,
    /// Wall-clock at which this component was emitted.
    ///
    /// THREAT_MODEL.md AV-4 (closed v0.1.8): stored as
    /// [`WireDateTime`] so the wire bytes the agent signed are
    /// preserved verbatim through canonicalization. Use `.parsed()`
    /// for time arithmetic; canonicalization uses `.wire()`.
    pub timestamp: super::WireDateTime,
    /// The agent's `data` dict, kept verbatim for JSONB storage. Use
    /// the typed accessors below to extract specific fields with
    /// schema validation.
    pub data: serde_json::Map<String, serde_json::Value>,
    /// v0.3.0 / TRACE_WIRE_FORMAT.md §4 (cc41f315f) — wire format
    /// 2.7.9 promoted `agent_id_hash` to a per-component required field
    /// (denormalized from the parent CompleteTrace envelope; agents
    /// emit them locked-equal). Optional in the struct because:
    ///   - 2.7.0 traces don't have it (must be `None` post-parse)
    ///   - 2.7.9 traces always have it (parser-rejected if missing —
    ///     enforced at the canonical reconstruction step)
    ///
    /// Cross-shape field injection defense (§3.1): at
    /// `trace_schema_version "2.7.0"`, the canonical reconstruction
    /// MUST IGNORE this field even if present on the wire. Only the
    /// envelope `agent_id_hash` is authoritative at 2.7.0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id_hash: Option<String>,
}

impl TraceComponent {
    /// Extract `attempt_index` per TRACE_WIRE_FORMAT.md §6.
    ///
    /// Mission (MISSION.md §3 anti-pattern #4): typed error on absence
    /// or shape mismatch; the dedup key downstream
    /// (`(trace_id, thought_id, event_type, attempt_index)`) cannot
    /// silently default to 0 because that would collapse multiple
    /// retry rows into one — exactly the data loss FSD §1 calls out.
    ///
    /// Returns `Err(MissingField)` if absent; `Err(NegativeAttemptIndex)`
    /// if negative (the agent's invariant); otherwise the value.
    pub fn attempt_index(&self) -> Result<u32, Error> {
        let v = self
            .data
            .get("attempt_index")
            .ok_or(Error::MissingField("attempt_index"))?;
        let n = v.as_i64().ok_or_else(|| Error::FieldTypeMismatch {
            field: "attempt_index",
            expected: "integer",
            got: json_type_name(v),
        })?;
        if n < 0 {
            return Err(Error::NegativeAttemptIndex(n));
        }
        // THREAT_MODEL.md AV-17 (v0.1.3): bounded conversion, no
        // silent truncation. MAX_ATTEMPT_INDEX is generous over
        // the production agent's retry budget (~5); values above
        // that bound are adversarial.
        let max = super::MAX_ATTEMPT_INDEX;
        if n > i64::from(max) {
            return Err(Error::AttemptIndexOutOfRange { got: n, max });
        }
        // Now safe: 0 <= n <= MAX_ATTEMPT_INDEX (= 1024) fits in u32.
        Ok(u32::try_from(n).expect("range-checked above"))
    }

    /// Extract the audit anchor from an `ACTION_RESULT` component
    /// (FSD §3.2; TRACE_WIRE_FORMAT.md §5.9).
    ///
    /// `Ok(None)` if this is not an `ACTION_RESULT` component or the
    /// audit fields are absent (older agents). `Ok(Some(_))` when the
    /// agent shipped them. `Err` if the fields are present but
    /// malformed (an in-spec agent never produces this; a malformed
    /// payload here is signal worth surfacing).
    pub fn audit_anchor(&self) -> Result<Option<AuditAnchor>, Error> {
        if self.event_type != ReasoningEventType::ActionResult {
            return Ok(None);
        }
        // Three required fields per FSD §3.2; all-or-nothing per the
        // ACTION_RESULT payload shape.
        let has_seq = self.data.contains_key("audit_sequence_number");
        let has_hash = self.data.contains_key("audit_entry_hash");
        let has_sig = self.data.contains_key("audit_signature");
        if !has_seq && !has_hash && !has_sig {
            return Ok(None);
        }
        // Re-parse the relevant subset as a typed AuditAnchor. We
        // intentionally re-serialize a new object so that downstream
        // `data` JSONB storage is untouched.
        let mut subset = serde_json::Map::new();
        for k in [
            "audit_sequence_number",
            "audit_entry_hash",
            "audit_signature",
            "audit_entry_id",
        ] {
            if let Some(v) = self.data.get(k) {
                subset.insert(k.to_owned(), v.clone());
            }
        }
        let anchor: AuditAnchor =
            serde_json::from_value(serde_json::Value::Object(subset)).map_err(Error::Json)?;
        Ok(Some(anchor))
    }

    /// Extract the cost summary from an `ACTION_RESULT` component
    /// (TRACE_WIRE_FORMAT.md §5.9).
    ///
    /// Other event types return `CostSummary::default()`. The wire
    /// format ships `cost_cents` (a float in cents) plus optional
    /// `cost_usd`-style fields elsewhere; we accept both names and
    /// normalize to USD.
    pub fn cost_summary(&self) -> CostSummary {
        if self.event_type != ReasoningEventType::ActionResult {
            return CostSummary::default();
        }
        let llm_calls = self
            .data
            .get("llm_calls")
            .and_then(|v| v.as_i64())
            .map(|n| n as i32);
        let tokens_total = self
            .data
            .get("tokens_total")
            .and_then(|v| v.as_i64())
            .map(|n| n as i32);
        let cost_usd = self
            .data
            .get("cost_usd")
            .and_then(|v| v.as_f64())
            .or_else(|| {
                self.data
                    .get("cost_cents")
                    .and_then(|v| v.as_f64())
                    .map(|c| c / 100.0)
            });
        let carbon_grams = self.data.get("carbon_grams").and_then(|v| v.as_f64());
        CostSummary {
            llm_calls,
            tokens_total,
            cost_usd,
            carbon_grams,
        }
    }

    /// Extract the typed `LLM_CALL` summary, for landing on the
    /// `trace_llm_calls` sibling table (FSD §3.3 step 4;
    /// `lens_027_trace_events.sql` lines 58-103).
    ///
    /// `Ok(None)` if this is not an `LLM_CALL` component. `Err` if
    /// it is an `LLM_CALL` but `data` is malformed — that is real
    /// signal: the wire format §5.10 fields are required by spec for
    /// every emission.
    pub fn llm_call(&self) -> Result<Option<LlmCallSummary>, Error> {
        if self.event_type != ReasoningEventType::LlmCall {
            return Ok(None);
        }
        let summary: LlmCallSummary =
            serde_json::from_value(serde_json::Value::Object(self.data.clone()))
                .map_err(Error::Json)?;
        Ok(Some(summary))
    }
}

/// v0.3.4 (CIRISPersist#13) — Deployment-profile block on the
/// `CompleteTrace` envelope. Required at `trace_schema_version 2.7.9`
/// per CIRISAgent FSD/TRACE_WIRE_FORMAT.md @ v2.7.9-stable §3.2,
/// included in the signed canonical bytes (§8) so values are
/// non-forgeable post-emission.
///
/// All 6 fields are required-on-the-wire at 2.7.9. `deployment_region`
/// MAY have value `null` (a valid declaration of "not disclosed",
/// distinct from absence-of-field which is malformed).
///
/// Persist accepts the agent's declared values verbatim — the closed-
/// enum constraints (`deployment_domain`, `deployment_type`,
/// `deployment_trust_mode`) live in the agent-side spec; persist's
/// role is ingest + verify, not enum-value gatekeeping. New enum
/// values land via spec PR without persist version bumps.
///
/// Cross-shape rule: 2.7.0 envelopes carrying a `deployment_profile`
/// field are silently ignored (the field doesn't enter the 2.7.0
/// canonical reconstruction). Same closure pattern as the per-component
/// `agent_id_hash` at 2.7.0.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeploymentProfile {
    /// Agent persona role (e.g. `ally`, `scout`, `echo-core`).
    pub agent_role: String,
    /// Agent code template ID (e.g. `ally-v3-default`).
    pub agent_template: String,
    /// What the agent is deployed for. Closed enum per spec §3.2.
    pub deployment_domain: String,
    /// Lifecycle stage (`development` / `test` / `staging` /
    /// `production` / `research` / `decommissioned`).
    pub deployment_type: String,
    /// ISO-3166-1 alpha-2, `global`, or `null` (not disclosed).
    pub deployment_region: Option<String>,
    /// Federation participation intent (`sovereign` / `limited_trust` /
    /// `federated_peer`).
    pub deployment_trust_mode: String,
    /// v56.0.0 (CIRISPersist#1089, CIRISAgent#1255; CC 3.1.5) — the run that
    /// produced this trace, closed vocabulary [`RUN_KINDS`]. `trace_format`
    /// v2.8.0 carries `run_kind` HERE rather than at the top level: the
    /// substrate (ciris-lens-core) assembles and signs the envelope, and
    /// `deployment_profile` is the only signed block the agent supplies. A
    /// SIGNED member: the profile serializes into the canonical bytes at every
    /// schema version that signs it (2.7.9, 3.0.0), so it cannot be added,
    /// dropped or edited after signing. Absent on every v2.7.x profile, whose
    /// serialized bytes are therefore unchanged. Admissible only with
    /// [`trace_format_version`](Self::trace_format_version) (the format gate,
    /// [`super::trace_format::check_trace_format`]). Read through
    /// [`CompleteTrace::signed_run_kind`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_kind: Option<String>,
    /// v56.0.0 (CIRISPersist#1089) — the trace FORMAT this trace declares
    /// (`"3.2.0"`), a signed member distinct from `trace_schema_version`
    /// (which stays the canonicalization epoch). The admission gate keys on
    /// it: a vendored format validates against its pinned schema
    /// ([`super::trace_format::VENDORED_TRACE_FORMATS`]); any other value is
    /// refused by name (`schema_unsupported_trace_format`), never truncated.
    /// Absent on v2.7.x traces.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_format_version: Option<String>,
    /// v60.1.0 (CIRISPersist#1089, CIRISAgent#1255 re-cut) — the axis
    /// calibration the agent's scorer ran under
    /// (`ciris_server.AXIS_CALIBRATION_VERSION`, `"crc-v2"` today). A SIGNED
    /// member of the `trace_format` v2.8.0 profile, required and nullable
    /// there, so it is tri-state here: absent (every v2.7.x profile, and the
    /// v2.8.0 cut vendored before the re-cut) serializes nothing; present
    /// `null` round-trips as `null`; a token round-trips as itself. Typed
    /// rather than dropped: a member lost on deserialization changes the
    /// re-canonicalized bytes and the signature no longer verifies.
    #[serde(
        default,
        deserialize_with = "present_member",
        skip_serializing_if = "Option::is_none"
    )]
    pub calibration_version: Option<Option<String>>,
    /// v60.1.0 (CIRISPersist#1089, CIRISAgent#878 / #1245) — the AGENT's
    /// pipeline provenance (which build, accord and persona produced the
    /// trace). A signed v2.8.0 profile member, absent on v2.7.x. Distinct
    /// from persist's own post-ingest `pipeline_metadata` column (stages and
    /// timings), which persist computes itself and never reads from here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pipeline_metadata: Option<AgentPipelineMetadata>,
}

/// v60.1.0 (CIRISPersist#1089) — `deployment_profile.pipeline_metadata`, the
/// agent's closed provenance object in `trace_format` v2.8.0. Every member is
/// present on the wire; `null` means the agent has no source for it, and is
/// serialized back as `null` so the signed bytes round-trip. Closed: an
/// unknown member is a parse error by name, never dropped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentPipelineMetadata {
    /// `CIRIS_VERSION` of the emitting agent build (`"2.15.0-stable"`).
    pub agent_version: String,
    /// `ACCORD_VERSION` the agent reasons under.
    pub accord_version: Option<String>,
    /// The persona the agent runs under (`AgentIdentityRoot.identity_hash`);
    /// `null` before the identity exists.
    pub identity_hash: Option<String>,
    /// The PDMA version; `null` until the agent versions it.
    pub pdma_version: Option<String>,
    /// The DSDMA domain registry version; `null` until the agent versions it.
    pub dsdma_domain_registry_version: Option<String>,
}

/// A member that is present (`Some`) whether it carries a value or `null`;
/// `#[serde(default)]` supplies `None` for an absent one. Keeps "absent" and
/// "present, null" apart, which a signed member must.
fn present_member<'de, D, T>(d: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d).map(Some)
}

/// CC 3.1.5 (CIRISConstitution#166) — the closed `run_kind` vocabulary.
///
/// v56.0.0 (CIRISPersist#1089, operator amendment 2026-10-14) — two values
/// join the production kind: `prod-personal` (a production run on a personal
/// install) and `prod-managed` (on a managed deployment; CIRISManager sets
/// it). The three production values admit alike; only `mock` is refused
/// (`trace_run_kind_mock`); `qa` and `battery` are admitted and labelled.
/// `production` stays valid, so v2.7.x traces admit unchanged. The vendored
/// `trace_format` v2.8.0 schema cut (`8c51028c…`) predates the amendment and
/// still lists four values, so a v2.8.0 trace carrying a new value is refused
/// by schema validation until the re-cut schema is vendored (I1037).
pub const RUN_KINDS: &[&str] = &[
    "production",
    "prod-personal",
    "prod-managed",
    "qa",
    "battery",
    "mock",
];

/// `CompleteTrace` envelope (TRACE_WIRE_FORMAT.md §3).
///
/// Mission alignment (MISSION.md §2 — `verify/`): the signature is
/// over the canonical bytes of this struct (TRACE_WIRE_FORMAT.md §8).
/// Field order, optionality, and types here directly affect what the
/// `verify::canonical` module can reproduce. Changing this struct's
/// shape invalidates every existing recorded signature — version-bump
/// schema and write a migrator.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompleteTrace {
    /// Stable trace identifier.
    pub trace_id: String,
    /// Thought-iteration identifier within the trace.
    pub thought_id: String,
    /// Optional per spec: not all internal thoughts (system probes)
    /// have parent tasks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    /// SHA-256 digest of the agent's identity tuple.
    pub agent_id_hash: String,

    /// When the trace started.
    ///
    /// THREAT_MODEL.md AV-4 (closed v0.1.8): see
    /// [`TraceComponent::timestamp`].
    pub started_at: super::WireDateTime,
    /// When the trace was sealed (`ACTION_RESULT` emitted).
    pub completed_at: super::WireDateTime,

    /// Privacy / bandwidth tier of the trace.
    pub trace_level: super::envelope::TraceLevel,
    /// Wire-format schema version this trace was emitted under.
    ///
    /// v0.4.3 (CIRISPersist#21): absent in pre-2.7.8.9 traces;
    /// defaults to `"2.7.legacy"`. See
    /// [`super::version::default_legacy_schema_version`].
    #[serde(default = "super::version::default_legacy_schema_version")]
    pub trace_schema_version: SchemaVersion,

    /// Sequence of components making up the trace.
    pub components: Vec<TraceComponent>,

    /// v0.3.4 (CIRISPersist#13) — Deployment-profile block. Required
    /// at `trace_schema_version 2.7.9` (validated post-parse via
    /// `BatchEnvelope::from_json`); ignored at 2.7.0 per the
    /// cross-shape rule. Optional in the struct because the field is
    /// absent from 2.7.0 envelopes. Included in the 2.7.9 signed
    /// canonical bytes (§8) between `completed_at` and `started_at`
    /// alphabetically.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment_profile: Option<DeploymentProfile>,

    /// v4.0 (CIRISPersist#160, FSD §12.0 item 1) — OPTIONAL producer
    /// cohort_scope: the CEG visibility/routing axis (CEG 0.4 wire
    /// format; 0.10 §10.1.4 admission semantics) the producer's
    /// distribution policy formed for this trace. Closed-set values
    /// `self | family | community | affiliations | species | biosphere
    /// | federation` (see [`crate::federation::types::cohort_scope`]).
    ///
    /// **Canonical-bytes-safe (MISSION §3, anti-pattern #6).** This
    /// field is NOT part of the signed canonical bytes — the
    /// canonicalizer (`verify::ed25519::canonical_payload_value` /
    /// `…_v279`) reconstructs from an explicit field allowlist that
    /// does NOT include this field, so adding it cannot change any
    /// existing trace's signed bytes. The `serde(default,
    /// skip_serializing_if)` pair additionally keeps the *serialized
    /// JSON* byte-identical for every producer that omits it (today:
    /// all of them): a trace without this field round-trips to the
    /// exact same JSON before and after this struct change. The
    /// substrate records the producer's value (or the default
    /// `'federation'`) into `trace_events.cohort_scope` at ingest
    /// (FSD §4.3, §12). Mirrors the `default_cohort_scope` /
    /// `is_default_cohort_scope` discipline on
    /// [`crate::federation::types::Attestation`].
    #[serde(
        default = "default_trace_cohort_scope",
        skip_serializing_if = "is_default_trace_cohort_scope"
    )]
    pub cohort_scope: String,
    /// v4.0 (CIRISPersist#160, FSD §12.0 item 1) — OPTIONAL scope
    /// **target** (FSD §4.3): the `family_id` / `community_id` the
    /// producer policy routed this trace to. `None` for the broad
    /// belonging-tiers (`affiliations` / `species` / `biosphere` /
    /// `federation`). For `cohort_scope == 'self'` the substrate
    /// IGNORES any caller-supplied value and resolves the owner
    /// identity from the verified signer at ingest (FSD §4.4, §12.0);
    /// never trust a caller-supplied self-target.
    ///
    /// Canonical-bytes-safe for the same reason as
    /// [`Self::cohort_scope`]: not in the signed allowlist; `serde`
    /// default `None` + `skip_serializing_if` keep omitting producers'
    /// JSON byte-identical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cohort_target_id: Option<String>,

    /// v54.1.0 (CC 3.1.5, CIRISConstitution#166 at rc8@8c8f536;
    /// CIRISAgent#1249) — the run that produced this trace, closed vocabulary
    /// `production | prod-personal | prod-managed | qa | battery | mock`
    /// ([`RUN_KINDS`]; the two `prod-*` values from v56.0.0). A SIGNED member:
    /// when present it is part of the canonical bytes every schema version's
    /// reconstruction signs over (`verify::ed25519::canonical_bytes_for_trace`),
    /// so it cannot be added, removed or changed after signing. Absent on
    /// every pre-#1249 trace, whose canonical bytes are therefore unchanged.
    /// `mock` is refused at federation-tier admission (`trace_run_kind_mock`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_kind: Option<String>,

    /// Base64-encoded Ed25519 signature over the canonical bytes
    /// (TRACE_WIRE_FORMAT.md §8).
    ///
    /// v62.0.0 (wave P7) — an earlier-form member. A v62 trace is signed by
    /// its `trace:complete:v1` statement (the batch event's `statement`), so
    /// it may omit this member (it reads as empty).
    #[serde(default)]
    pub signature: String,
    /// Key identifier for verification lookup.
    ///
    /// v62.0.0 (wave P7) — may be omitted beside a statement; the ingest
    /// pipeline then sets it to the statement's verified `iss` (the agent's
    /// identity-ref), so every downstream reader names the signer the door
    /// checked.
    #[serde(default)]
    pub signature_key_id: String,

    /// v7.2.0 (CIRISPersist#225) — the producer's ML-DSA-65 half of the
    /// per-trace envelope signature: base64 (standard) ML-DSA-65
    /// signature over the SAME canonical bytes the Ed25519
    /// [`signature`](Self::signature) covers. The `verify_hybrid` (deleted v62.0.0)
    /// primitive binds the PQC sig to the classical one (it signs
    /// `canonical || classical_sig`), so the two halves cannot be
    /// stripped or recombined.
    ///
    /// `None` carries two distinct meanings, disambiguated by the
    /// ingest [`VerifyMode`](crate::ingest::VerifyMode):
    /// - In [`VerifyMode::Full`](crate::ingest::VerifyMode::Full) (new
    ///   federation writes) a `None` here is a **classical-only trace
    ///   and is REJECTED at admission** — the trace-tier hard cut. No
    ///   `require_hybrid: false` posture.
    /// - In [`VerifyMode::TrustPreVerified`](crate::ingest::VerifyMode::TrustPreVerified)
    ///   (the `2.7.legacy` import carve-out) a `None` is legitimate: the
    ///   original 1.9.x Ed25519 sig is provenance only (already imported
    ///   pre-verified, not re-verifiable). Persist does not re-run verify
    ///   in that mode, so the gate does not apply.
    ///
    /// **Canonical-bytes-safe (MISSION §3, anti-pattern #6).** Like
    /// [`cohort_scope`](Self::cohort_scope), this field is NOT part of
    /// the signed canonical bytes — the canonicalizer reconstructs from
    /// a fixed field allowlist that excludes it. The `serde(default,
    /// skip_serializing_if)` pair keeps the serialized JSON byte-
    /// identical for every producer that omits it (the signature itself
    /// is over the classical canonical, so adding the column cannot
    /// change any existing trace's signed bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_ml_dsa_65: Option<String>,
    /// v7.2.0 (CIRISPersist#225) — the producer's ML-DSA-65 public key,
    /// base64 (standard) 1952-byte raw key, asserted on the envelope.
    /// The Ed25519 pubkey is resolved from `accord_public_keys` by
    /// [`signature_key_id`](Self::signature_key_id); that directory is
    /// Ed25519-only, so the PQC pubkey rides the envelope and is bound
    /// into the hybrid verify. A forged pubkey fails the signature
    /// check — asserting a pubkey here cannot by itself confer trust.
    /// `None` together with [`signature_ml_dsa_65`](Self::signature_ml_dsa_65)
    /// (both-or-neither, enforced by `verify_hybrid`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pubkey_ml_dsa_65: Option<String>,
    /// v7.2.0 (CIRISPersist#225) — the producer's ML-DSA-65 key
    /// identifier (provenance; may differ from the Ed25519
    /// [`signature_key_id`](Self::signature_key_id)). Stored verbatim;
    /// not load-bearing for verify (the bound hybrid signature is).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pqc_key_id: Option<String>,
}

impl CompleteTrace {
    /// v56.0.0 (CIRISPersist#1089) — the trace's signed `run_kind`, from
    /// EITHER place a producer signs it: the top-level member (v2.7.x
    /// producers, CIRISAgent#1249) or `deployment_profile.run_kind`
    /// (`trace_format` v2.8.0). Every run-kind gate reads THIS, never the
    /// field alone, so a v2.8.0 mock run cannot read as "none". Where both
    /// are present they must agree (`schema_run_kind_conflict` at parse,
    /// [`super::trace_format::check_trace_format`]); the top level wins only
    /// on a trace that never passed that gate.
    #[must_use]
    pub fn signed_run_kind(&self) -> Option<&str> {
        self.run_kind
            .as_deref()
            .or_else(|| {
                self.deployment_profile
                    .as_ref()
                    .and_then(|p| p.run_kind.as_deref())
            })
            .or_else(|| {
                // v62.0.2 — a trace that DECLARES a format (3.2.0) states its
                // run_kind in every component's signed data; the gate has
                // checked they agree. A trace with no format keeps v62.0.0's
                // reading.
                self.deployment_profile
                    .as_ref()
                    .and_then(|p| p.trace_format_version.as_ref())?;
                super::trace_format::components_run_kind(self)
                    .ok()
                    .flatten()
            })
    }

    /// v62.0.0 (P7-fix9; CIRISAgent#1370, CC 3.1.5) — **does ANY signed place
    /// of this trace say `mock`?** The top level, `deployment_profile.run_kind`
    /// ([`Self::signed_run_kind`]), or any component's `data.run_kind` (the
    /// components' data are inside the signed bytes on every wire: the
    /// canonical payload, and the row's blob). Fails closed: one signed `mock`
    /// is a mock run, whatever the other places say; a disagreement is not a
    /// refusal of its own. Reads only the trace as signed, never a projection.
    /// Mirrored, over JSON, by `federation::steward_purge::trace_signs_mock`.
    #[must_use]
    pub fn signs_mock_run(&self) -> bool {
        const MOCK: &str = "mock";
        self.signed_run_kind() == Some(MOCK)
            || self
                .components
                .iter()
                .any(|c| c.data.get("run_kind").and_then(serde_json::Value::as_str) == Some(MOCK))
    }

    /// v62.0.0 (P7-fix9; the lead's ruling, mock-dominant) — **the trace's
    /// EFFECTIVE run kind**, what a manifest carries: `"mock"` when ANY signed
    /// place says so ([`Self::signs_mock_run`]), otherwise exactly
    /// [`Self::signed_run_kind`] (`None` stays `None`). Every non-mock trace's
    /// manifest is byte-identical to before; a component-only mock's manifest
    /// now says `mock`, so the federation-tier gate (which reads the manifest)
    /// refuses it wherever the row arrives.
    #[must_use]
    pub fn effective_run_kind(&self) -> Option<&str> {
        if self.signs_mock_run() {
            Some("mock")
        } else {
            self.signed_run_kind()
        }
    }

    /// v62.0.5 (CC FINAL run_kind ruling, 12-04; CC 3.1.5) — **the `run_kind`
    /// the SEAL states**, the top-level member of a `trace:complete:v1` row,
    /// derived from the components' SIGNED `data.run_kind`:
    ///
    /// - any component `mock` → `mock` (mock-dominant, as ever);
    /// - otherwise every component states one of the six and they all agree
    ///   → that value;
    /// - otherwise the seal REFUSES (`trace_field_shape_violation`): a trace
    ///   with no components, a component stating none, a value outside
    ///   [`RUN_KINDS`], or two different non-mock values. Never a default,
    ///   never truncated.
    ///
    /// `deployment_profile.run_kind` is NOT read: the agent does not sign it.
    /// Neither is the trace's own top-level `run_kind` member.
    ///
    /// # Errors
    /// [`RunKindRefusal`], naming why.
    pub fn sealed_run_kind(&self) -> Result<&'static str, RunKindRefusal> {
        let kinds: Vec<Option<&str>> = self
            .components
            .iter()
            .map(|c| c.data.get("run_kind").and_then(serde_json::Value::as_str))
            .collect();
        if kinds.is_empty() {
            return Err(RunKindRefusal::NoComponents);
        }
        if kinds.contains(&Some("mock")) {
            return Ok("mock");
        }
        let mut seen: Option<&'static str> = None;
        for (i, k) in kinds.iter().enumerate() {
            let Some(k) = k else {
                return Err(RunKindRefusal::Missing { component: i });
            };
            let Some(known) = RUN_KINDS.iter().find(|r| **r == *k) else {
                return Err(RunKindRefusal::Unknown {
                    component: i,
                    value: (*k).to_owned(),
                });
            };
            match seen {
                Some(prev) if prev != *known => {
                    return Err(RunKindRefusal::Disagree {
                        first: prev,
                        second: known,
                    })
                }
                _ => seen = Some(known),
            }
        }
        // `kinds` is non-empty and every entry set `seen`.
        seen.ok_or(RunKindRefusal::NoComponents)
    }
}

/// Why a trace's `run_kind` cannot be sealed ([`CompleteTrace::sealed_run_kind`]);
/// every arm is the one token [`RunKindRefusal::TOKEN`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RunKindRefusal {
    /// The trace has no components, so no signed value to derive from.
    NoComponents,
    /// A component states no `data.run_kind`.
    Missing {
        /// The component's index.
        component: usize,
    },
    /// A component states a value outside [`RUN_KINDS`].
    Unknown {
        /// The component's index.
        component: usize,
        /// The value stated.
        value: String,
    },
    /// Two components state different non-mock values.
    Disagree {
        /// One value.
        first: &'static str,
        /// The other.
        second: &'static str,
    },
}

impl RunKindRefusal {
    /// CC's refusal token (CC 3.1.5: "refused, never truncated").
    pub const TOKEN: &'static str = "trace_field_shape_violation";
}

impl std::fmt::Display for RunKindRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoComponents => write!(f, "the trace has no component to state a run_kind"),
            Self::Missing { component } => {
                write!(f, "component {component} states no data.run_kind")
            }
            Self::Unknown { component, value } => write!(
                f,
                "component {component} states data.run_kind {value:?}, not one of {RUN_KINDS:?}"
            ),
            Self::Disagree { first, second } => write!(
                f,
                "components state different run_kinds ({first:?} and {second:?}), neither mock"
            ),
        }
    }
}

/// v4.0 (CIRISPersist#160) — default `cohort_scope` for a trace whose
/// producer omitted the field. Matches the `trace_events.cohort_scope`
/// column DEFAULT (`'federation'`, FSD §12), so existing producers
/// (none of which emit cohort_scope today) ride the federation tier,
/// which is the pre-v4.0 substrate behavior.
fn default_trace_cohort_scope() -> String {
    "federation".to_string()
}

/// True iff `cohort_scope` equals the default. Used by serde
/// `skip_serializing_if` so a trace that omits the field serializes
/// byte-identically before and after the v4.0 schema bump (MISSION §3
/// byte-exactness). Mirrors `federation::types::is_default_cohort_scope`.
fn is_default_trace_cohort_scope(s: &str) -> bool {
    s == "federation"
}

/// JSON-type-name for error messages.
fn json_type_name(v: &serde_json::Value) -> &'static str {
    match v {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "bool",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

#[cfg(test)]
mod tests {
    use super::super::events::LlmCallStatus;
    use super::*;

    fn component(
        component_type: ComponentType,
        event_type: ReasoningEventType,
        data: serde_json::Value,
    ) -> TraceComponent {
        let serde_json::Value::Object(map) = data else {
            panic!("data must be a JSON object")
        };
        TraceComponent {
            component_type,
            event_type,
            timestamp: "2026-04-30T00:16:00Z".parse().unwrap(),
            data: map,
            agent_id_hash: None,
        }
    }

    /// Mission category §4 "Schema parity": typed accessor extracts
    /// `attempt_index` byte-for-byte. Negative attempt_index is
    /// rejected — the dedup key cannot silently fold rows.
    #[test]
    fn attempt_index_extracts_typed() {
        let c = component(
            ComponentType::Conscience,
            ReasoningEventType::ConscienceResult,
            serde_json::json!({"attempt_index": 3}),
        );
        assert_eq!(c.attempt_index().unwrap(), 3);
    }

    #[test]
    fn attempt_index_missing_is_typed_error() {
        let c = component(
            ComponentType::Conscience,
            ReasoningEventType::ConscienceResult,
            serde_json::json!({}),
        );
        let err = c.attempt_index().unwrap_err();
        assert!(
            matches!(err, Error::MissingField("attempt_index")),
            "got {err:?}"
        );
    }

    #[test]
    fn attempt_index_negative_rejected() {
        // Mission (MISSION.md §3 anti-pattern #9): malformed agent
        // data surfaces as a typed error. A negative attempt_index
        // would pretend a retry never happened.
        let c = component(
            ComponentType::Conscience,
            ReasoningEventType::ConscienceResult,
            serde_json::json!({"attempt_index": -1}),
        );
        let err = c.attempt_index().unwrap_err();
        assert!(
            matches!(err, Error::NegativeAttemptIndex(-1)),
            "got {err:?}"
        );
    }

    /// THREAT_MODEL.md AV-17 regression (v0.1.3): values above
    /// MAX_ATTEMPT_INDEX are rejected with a typed error rather
    /// than silently truncating via `as u32` to collide with a
    /// legitimate retry-0 row on the dedup tuple.
    #[test]
    fn attempt_index_above_max_rejected() {
        // 2^32 — would have wrapped to 0 under the pre-fix `as u32`.
        let c = component(
            ComponentType::Conscience,
            ReasoningEventType::ConscienceResult,
            serde_json::json!({"attempt_index": 4_294_967_296i64}),
        );
        let err = c.attempt_index().unwrap_err();
        match err {
            Error::AttemptIndexOutOfRange { got, max } => {
                assert_eq!(got, 4_294_967_296);
                assert_eq!(max, super::super::MAX_ATTEMPT_INDEX);
            }
            other => panic!("expected AttemptIndexOutOfRange, got {other:?}"),
        }
    }

    /// THREAT_MODEL.md AV-17: just above the bound also rejects;
    /// MAX_ATTEMPT_INDEX itself is accepted.
    #[test]
    fn attempt_index_max_plus_one_rejected_max_accepted() {
        let max = super::super::MAX_ATTEMPT_INDEX;
        // Accepted at the bound:
        let c_ok = component(
            ComponentType::Conscience,
            ReasoningEventType::ConscienceResult,
            serde_json::json!({"attempt_index": max}),
        );
        assert_eq!(c_ok.attempt_index().unwrap(), max);

        // Rejected one above:
        let c_bad = component(
            ComponentType::Conscience,
            ReasoningEventType::ConscienceResult,
            serde_json::json!({"attempt_index": (max as i64) + 1}),
        );
        assert!(matches!(
            c_bad.attempt_index(),
            Err(Error::AttemptIndexOutOfRange { .. })
        ));
    }

    #[test]
    fn attempt_index_wrong_type_rejected() {
        let c = component(
            ComponentType::Conscience,
            ReasoningEventType::ConscienceResult,
            serde_json::json!({"attempt_index": "not a number"}),
        );
        let err = c.attempt_index().unwrap_err();
        assert!(matches!(
            err,
            Error::FieldTypeMismatch {
                field: "attempt_index",
                ..
            }
        ));
    }

    /// Mission category §4 "Schema parity": audit anchor extracted
    /// only on ACTION_RESULT; absent on other components by design
    /// (FSD §3.2 — populated only on the `ACTION_RESULT` row).
    #[test]
    fn audit_anchor_only_on_action_result() {
        // Anchor present + ACTION_RESULT → Some
        let c = component(
            ComponentType::Action,
            ReasoningEventType::ActionResult,
            serde_json::json!({
                "attempt_index": 0,
                "audit_sequence_number": 42,
                "audit_entry_hash": "abcd",
                "audit_signature": "BBBB",
            }),
        );
        let a = c
            .audit_anchor()
            .unwrap()
            .expect("ACTION_RESULT should expose anchor");
        assert_eq!(a.audit_sequence_number, 42);

        // Anchor present but on a non-ACTION_RESULT component → None
        // (MDD: types prevent the wrong field from leaking into the
        // wrong row).
        let c2 = component(
            ComponentType::Conscience,
            ReasoningEventType::ConscienceResult,
            serde_json::json!({
                "audit_sequence_number": 999,
            }),
        );
        assert!(c2.audit_anchor().unwrap().is_none());

        // ACTION_RESULT but no anchor fields (older agent) → None,
        // not error.
        let c3 = component(
            ComponentType::Action,
            ReasoningEventType::ActionResult,
            serde_json::json!({"attempt_index": 0}),
        );
        assert!(c3.audit_anchor().unwrap().is_none());
    }

    #[test]
    fn cost_summary_handles_cost_cents_to_usd() {
        // §5.9 ships `cost_cents`; we normalize to USD.
        let c = component(
            ComponentType::Action,
            ReasoningEventType::ActionResult,
            serde_json::json!({
                "attempt_index": 0,
                "llm_calls": 13,
                "tokens_total": 28000,
                "cost_cents": 27.6,
            }),
        );
        let cs = c.cost_summary();
        assert_eq!(cs.llm_calls, Some(13));
        assert_eq!(cs.tokens_total, Some(28000));
        assert!((cs.cost_usd.unwrap() - 0.276).abs() < 1e-9);
    }

    #[test]
    fn cost_summary_only_on_action_result() {
        let c = component(
            ComponentType::LlmCall,
            ReasoningEventType::LlmCall,
            serde_json::json!({"attempt_index": 0, "cost_usd": 0.05}),
        );
        let cs = c.cost_summary();
        // LLM_CALL costs are *per-call* and live on trace_llm_calls,
        // not denormalized on the parent event row.
        assert!(cs.cost_usd.is_none());
    }

    #[test]
    fn llm_call_summary_round_trip() {
        let c = component(
            ComponentType::LlmCall,
            ReasoningEventType::LlmCall,
            serde_json::json!({
                "handler_name": "EthicalPDMA",
                "service_name": "OpenAICompatibleLLM",
                "timestamp": "2026-04-30T00:15:54.012Z",
                "model": "google/gemma-4-31B-it",
                "base_url": "https://api.together.xyz/v1",
                "duration_ms": 90000.0,
                "status": "ok",
                "prompt_tokens": 8192,
                "completion_tokens": 512,
                "attempt_count": 1,
                "retry_count": 0,
                "attempt_index": 4
            }),
        );
        let summary = c.llm_call().unwrap().expect("LLM_CALL → Some");
        assert_eq!(summary.handler_name, "EthicalPDMA");
        assert_eq!(summary.status, LlmCallStatus::Ok);
        assert_eq!(summary.duration_ms, 90000.0);
        assert_eq!(summary.attempt_index, 4);
    }

    #[test]
    fn complete_trace_parses_with_components() {
        // Pulled from TRACE_WIRE_FORMAT.md §11 (worked example),
        // stripped to the minimum to exercise the typed shape.
        let json = serde_json::json!({
            "trace_id": "trace-th_std_abc-20260430001553",
            "thought_id": "th_std_abc",
            "task_id": "ACCEPT_INCOMPLETENESS_xyz",
            "agent_id_hash": "deadbeef",
            "started_at": "2026-04-30T00:15:53.123456+00:00",
            "completed_at": "2026-04-30T00:16:12.789012+00:00",
            "trace_level": "generic",
            "trace_schema_version": "2.7.0",
            "components": [
                {
                    "component_type": "observation",
                    "event_type": "THOUGHT_START",
                    "timestamp": "2026-04-30T00:15:53.123Z",
                    "data": {"attempt_index": 0, "thought_type": "standard"}
                },
                {
                    "component_type": "action",
                    "event_type": "ACTION_RESULT",
                    "timestamp": "2026-04-30T00:16:12.789Z",
                    "data": {
                        "attempt_index": 0,
                        "audit_sequence_number": 42,
                        "audit_entry_hash": "abcd",
                        "audit_signature": "BBBB",
                        "llm_calls": 13,
                        "tokens_total": 28000,
                        "cost_cents": 27.6
                    }
                }
            ],
            "signature": "AAAA",
            "signature_key_id": "ciris-agent-key:dead"
        });
        let trace: CompleteTrace = serde_json::from_value(json).unwrap();
        assert_eq!(trace.components.len(), 2);

        let first = &trace.components[0];
        assert_eq!(first.event_type, ReasoningEventType::ThoughtStart);
        assert_eq!(first.attempt_index().unwrap(), 0);
        assert!(
            first.audit_anchor().unwrap().is_none(),
            "anchor only on ACTION_RESULT"
        );

        let last = &trace.components[1];
        assert_eq!(last.event_type, ReasoningEventType::ActionResult);
        let anchor = last.audit_anchor().unwrap().expect("anchor present");
        assert_eq!(anchor.audit_sequence_number, 42);
        let cs = last.cost_summary();
        assert_eq!(cs.llm_calls, Some(13));
    }

    /// Mission category §4 "Idempotency": the dedup key
    /// `(agent_id_hash, trace_id, thought_id, event_type, attempt_index)`
    /// is derivable from typed values (THREAT_MODEL.md AV-9).
    #[test]
    fn dedup_key_components_typed() {
        let agent_id_hash = "deadbeef";
        let trace_id = "trace-x";
        let thought_id = "th_x";
        let c = component(
            ComponentType::Conscience,
            ReasoningEventType::ConscienceResult,
            serde_json::json!({"attempt_index": 2}),
        );
        let attempt = c.attempt_index().unwrap();
        // The five-tuple lands as concrete typed values, never as
        // serde_json::Value.
        let dedup_key = (
            agent_id_hash.to_owned(),
            trace_id.to_owned(),
            thought_id.to_owned(),
            c.event_type,
            attempt,
        );
        assert_eq!(dedup_key.3, ReasoningEventType::ConscienceResult);
        assert_eq!(dedup_key.4, 2);
    }

    /// v4.0 (CIRISPersist#160, FSD §12.0 item 1) — CANONICAL-BYTES /
    /// JSON BYTE-EXACTNESS proof (MISSION §3, anti-pattern #6).
    ///
    /// A trace whose producer OMITS the new optional `cohort_scope` /
    /// `cohort_target_id` fields (i.e. EVERY current producer) MUST:
    ///   (a) deserialize with the defaults `'federation'` / `None`, and
    ///   (b) re-serialize to JSON byte-IDENTICAL to the input — so the
    ///       wire bytes a producer round-trips through `CompleteTrace`
    ///       are unchanged by this schema bump, and any path that
    ///       re-serializes the trace (extract, decompose fixtures)
    ///       produces the same bytes as before the field was added.
    ///
    /// This is the `skip_serializing_if` guarantee: federation-default
    /// scope + None target serialize to *nothing*, so the field's
    /// existence is invisible on the wire until a producer opts in.
    #[test]
    fn cohort_scope_omitted_round_trips_byte_identical() {
        // A wire body with NO cohort_scope / cohort_target_id keys.
        let wire = serde_json::json!({
            "trace_id": "trace-cohort-omitted",
            "thought_id": "th_x",
            "agent_id_hash": "deadbeef",
            "started_at": "2026-04-30T00:15:53.123456Z",
            "completed_at": "2026-04-30T00:16:12.789012Z",
            "trace_level": "generic",
            "trace_schema_version": "2.7.0",
            "components": [],
            "signature": "AAAA",
            "signature_key_id": "ciris-agent-key:dead"
        });

        // The byte-exactness invariant is about the struct's serialized
        // form, not key ordering between a hand-built Value and the
        // struct. Serialize the struct, deserialize, re-serialize — and
        // assert the output is identical AND carries neither cohort key.
        // That is the `skip_serializing_if` guarantee: a producer that
        // omits the fields produces the exact same bytes round-trip
        // after round-trip, with the fields invisible.
        let trace: CompleteTrace = serde_json::from_value(wire).unwrap();
        // (a) defaults landed.
        assert_eq!(
            trace.cohort_scope, "federation",
            "omitted cohort_scope must default to 'federation'"
        );
        assert_eq!(
            trace.cohort_target_id, None,
            "omitted cohort_target_id must default to None"
        );

        // (b) serialize the struct — the default scope + None target
        // are dropped entirely (skip_serializing_if).
        let serialized = serde_json::to_string(&trace).unwrap();
        assert!(
            !serialized.contains("cohort_scope"),
            "default cohort_scope must NOT appear on the wire: {serialized}"
        );
        assert!(
            !serialized.contains("cohort_target_id"),
            "None cohort_target_id must NOT appear on the wire: {serialized}"
        );

        // (c) byte-stable round-trip: re-deserialize + re-serialize is
        // byte-identical, proving the struct's wire form is fixed by
        // this schema bump for omitting producers.
        let reparsed: CompleteTrace = serde_json::from_str(&serialized).unwrap();
        let reserialized = serde_json::to_string(&reparsed).unwrap();
        assert_eq!(
            serialized, reserialized,
            "a trace omitting cohort fields must round-trip byte-identically \
             (MISSION §3 byte-exactness)"
        );
    }

    /// v4.0 — the SIGNED canonical bytes (verify path) are unaffected
    /// by the new fields regardless of their value. The canonicalizer
    /// reconstructs from an explicit field allowlist that excludes
    /// cohort_scope, so a producer that sets cohort_scope produces the
    /// SAME signed bytes as one that omits it — existing signatures
    /// verify unchanged.
    #[test]
    fn cohort_scope_does_not_enter_signed_canonical_bytes() {
        let mut base = CompleteTrace {
            trace_id: "trace-canon".into(),
            thought_id: "th_x".into(),
            task_id: None,
            agent_id_hash: "deadbeef".into(),
            started_at: "2026-04-30T00:15:53.123456Z".parse().unwrap(),
            completed_at: "2026-04-30T00:16:12.789012Z".parse().unwrap(),
            trace_level: crate::schema::TraceLevel::Generic,
            trace_schema_version: SchemaVersion::parse("2.7.0").unwrap(),
            components: vec![],
            deployment_profile: None,
            cohort_scope: "federation".into(),
            cohort_target_id: None,
            signature: String::new(),
            signature_key_id: "k".into(),
            signature_ml_dsa_65: None,
            pubkey_ml_dsa_65: None,
            pqc_key_id: None,
            run_kind: None,
        };
        let canon_default = crate::verify::ed25519::canonical_payload_value(&base);

        // Flip to a scoped value with a target — the signed bytes must
        // be unchanged (the field is not in the allowlist).
        base.cohort_scope = "community".into();
        base.cohort_target_id = Some("community-key:xyz".into());
        let canon_scoped = crate::verify::ed25519::canonical_payload_value(&base);

        assert_eq!(
            canon_default, canon_scoped,
            "cohort_scope / cohort_target_id must NOT enter the signed \
             canonical bytes — existing signatures must still verify"
        );
    }
}
