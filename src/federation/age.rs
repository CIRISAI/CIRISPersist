//! v11.5.0 (CIRISPersist#306, CC 3.3.12 / CC 1.15.6) — the **I1 age band**:
//! the substrate primitive that resolves a key's verified age band from its
//! incoming age attestations, so the CC 3.2 user-target steward-binding gate
//! and the minor-stewardship liveness predicate can be machine-checked.
//!
//! Age tokens travel as the `dimension` of a `scores` row (CC 2.4 registers
//! both stems as dimension families), or — for rows written before v53.0.0
//! (CIRISPersist#975) — as the **`attestation_type`** string itself. Both
//! shapes resolve identically ([`super::row_type::claim_token`]):
//!
//! - `age_assurance:*` — the **witness** rung (provider/government). The
//!   `attestation_type` is reserved to a `witness`-role emitter at admission
//!   (see [`super::admission::check_reserved_prefix_admission`]). Authoritative.
//!   v13.0.0 (CIRISPersist#368, CC 3.4.11/3.4.13): the row names its SUBJECT
//!   via `attested_key_id` — the same cross-subject edge shape `delegates_to`
//!   uses — so a witness graduates a **different** subject's band by emitting
//!   with [`EmitAttestationInput::attested_key_id`](super::EmitAttestationInput::attested_key_id)
//!   `= Some(subject)` (e.g. over [`crate::Engine::emit_attestation`]).
//!   A subject MUST NOT emit on `age_assurance:` — attester==attested is
//!   rejected at admission AND ignored here at read time (defense-in-depth),
//!   so nobody self-mints their own graduation.
//! - `age_self_declared:*` — the **self** rung (subject-signed onboarding
//!   "state your band"). A self-declared **adult is IGNORED** here — the
//!   one-way ratchet: a subject may self-declare MINOR to LOWER its own
//!   access, but may NEVER self-graduate to adult. Only a self-declared minor
//!   counts.
//!
//! **Resolution** (v62.0.0, K2-fix14: the CC 3.4.11 read-union,
//! `band_fine_of_rows`):
//!   1. among live witness-rung rows, the HIGHEST assurance level wins
//!      (government > provider); at that level the most protective band
//!      wins (CC 3.4.13 fail-secure);
//!   2. a live self-declared MINOR band LOWERS that reading, never raises it;
//!   3. [`AgeBand::Unknown`] when no usable age row is held (the
//!      presumption-of-sovereignty default: a person with no age proof is
//!      NOT treated as a stewardable minor; CC 1.15.6).
//!
//! **Liveness (v62.0.0 K2-fix16, the T8 pattern):** the reading is taken at
//! an instant t: each signer's newest non-retracted row dated at or before t,
//! counted only if it covers t (`asserted_at <= t < expires_at`); a
//! retraction counts from its own instant. [`age_band_as_of`] takes t from
//! the act being judged; [`age_band`] / [`age_band_fine`] are HOST-EDGE
//! reads at this node's clock (CC 2.7.9). The three-valued band is exposed verbatim over FFI so #309
//! can layer a content-protective `unknown → minor` resolution on the CONTENT
//! axis without changing THIS primitive (the steward-binding axis keeps
//! `unknown` = non-minor = self-sovereign).

use super::attestation_query::{AttestationQuery, FOLD_PAGE};
use super::{Error, FederationDirectory};

/// v11.9.0 (CIRISPersist#309, CC 3.4.13 Q1) — the **four-band age
/// vocabulary** that rides the `{band}` slot of the `age_assurance:{level}:
/// {band}:v1` / `age_self_declared:band:{band}:v1` tokens. These are the finer
/// grain ABOVE the unchanged binary `minor`/`adult` wire predicate (CC
/// 3.4.13 Q1: "the four-band granularity is a policy/vocabulary layer above
/// the unchanged binary wire predicate, never a replacement of it"). `minor`
/// = the union of the three sub-18 bands.
///
/// Operator-approved defaults (CIRISPersist#309), documented as named
/// consts. The tokens use the existing underscore convention (matching
/// `age_self_declared:band:minor`).
pub mod band {
    /// Under-13 band (CC 3.4.13 Q1 "under-13"). The most protective minor
    /// band; the fail-secure default a CONTENT-axis consumer resolves an
    /// absent/declined/unknown assurance DOWN to (CC 3.4.13 Q1 fail-secure).
    pub const UNDER_13: &str = "under_13";
    /// Early-teen band (CC 3.4.13 Q1 "13–15").
    pub const EARLY_TEEN_13_15: &str = "13_15";
    /// Older-teen band (CC 3.4.13 Q1 "16–17"). CC 3.4.13 Q2 sets the
    /// self-consent floor at 16 (a policy layer above this substrate band).
    pub const OLDER_TEEN_16_17: &str = "16_17";
    /// Adult band (CC 3.4.13 Q1 "adult (18+)"). Same token as the binary
    /// `adult` wire predicate — an adult has no finer sub-band.
    pub const ADULT: &str = "adult";
    /// The coarse binary minor token (CC 3.2 / CC 3.4.11 wire predicate).
    /// Recognized as `minor` = the union of the three sub-18 bands.
    pub const MINOR: &str = "minor";
}

/// v11.9.0 (CIRISPersist#309, CC 3.4.13 Q1) — the **finer** four-band age
/// vocabulary, the policy layer ABOVE the binary [`AgeBand`] wire predicate.
/// The three sub-18 variants all coarsen to [`AgeBand::Minor`]
/// ([`Self::is_minor`] / [`Self::coarsen`]); `Adult`/`Unknown` map through
/// unchanged. Resolved by [`age_band_fine`].
///
/// Like [`AgeBand`] this primitive is **three-axis-neutral**: it returns
/// [`AgeBandFine::Unknown`] verbatim when there is no usable proof. A
/// CONTENT-axis consumer floors `Unknown` DOWN to the most-protective
/// [`AgeBandFine::Under13`] (CC 3.4.13 Q1 fail-secure); the steward-binding
/// axis keeps `Unknown` = non-minor = self-sovereign (CC 1.15.6). The
/// primitive does NOT bake either policy in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgeBandFine {
    /// Under-13 (most protective). Coarsens to [`AgeBand::Minor`].
    Under13,
    /// 13–15 early-teen. Coarsens to [`AgeBand::Minor`].
    EarlyTeen13_15,
    /// 16–17 older-teen. Coarsens to [`AgeBand::Minor`].
    OlderTeen16_17,
    /// 18+ adult. Coarsens to [`AgeBand::Adult`].
    Adult,
    /// No usable age proof. Coarsens to [`AgeBand::Unknown`].
    Unknown,
}

impl AgeBandFine {
    /// The stable FFI/telemetry token
    /// (`"under_13"` / `"13_15"` / `"16_17"` / `"adult"` / `"unknown"`).
    pub fn as_str(self) -> &'static str {
        match self {
            AgeBandFine::Under13 => band::UNDER_13,
            AgeBandFine::EarlyTeen13_15 => band::EARLY_TEEN_13_15,
            AgeBandFine::OlderTeen16_17 => band::OLDER_TEEN_16_17,
            AgeBandFine::Adult => band::ADULT,
            AgeBandFine::Unknown => "unknown",
        }
    }

    /// `minor` is derivable — any of the three sub-18 bands (CC 3.4.13 Q1
    /// "`minor` = the union of the three sub-bands").
    pub fn is_minor(self) -> bool {
        matches!(
            self,
            AgeBandFine::Under13 | AgeBandFine::EarlyTeen13_15 | AgeBandFine::OlderTeen16_17
        )
    }

    /// Coarsen to the binary [`AgeBand`] wire predicate (the three sub-18
    /// bands → [`AgeBand::Minor`]).
    pub fn coarsen(self) -> AgeBand {
        match self {
            _ if self.is_minor() => AgeBand::Minor,
            AgeBandFine::Adult => AgeBand::Adult,
            _ => AgeBand::Unknown,
        }
    }

    /// Protectiveness rank (LOWER = more protective). Used to take the
    /// most-protective of several self-declared minor sub-bands (self may
    /// only ratchet DOWN — CC 3.4.11 "`self` is unfalsifiable").
    fn protection_rank(self) -> u8 {
        match self {
            AgeBandFine::Under13 => 0,
            AgeBandFine::EarlyTeen13_15 => 1,
            AgeBandFine::OlderTeen16_17 => 2,
            AgeBandFine::Adult => 3,
            AgeBandFine::Unknown => 4,
        }
    }
}

/// The I1 age band of a key (CC 3.3.12). Three-valued: a person with no
/// usable age attestation resolves to [`AgeBand::Unknown`], which the
/// steward-binding gate treats as NON-minor (un-stewardable —
/// presumption-of-sovereignty, CC 1.15.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgeBand {
    /// A proven under-18 (a live witness `age_assurance:*:minor` OR a live
    /// self-declared `age_self_declared:*:minor`).
    Minor,
    /// A proven over-18 (a live witness `age_assurance:*:adult`). A
    /// self-declared adult does NOT confer this (the one-way ratchet).
    Adult,
    /// No usable age proof — treated as non-minor / self-sovereign on the
    /// steward-binding axis.
    Unknown,
}

impl AgeBand {
    /// The stable FFI/telemetry string token (`"minor"` / `"adult"` /
    /// `"unknown"`).
    pub fn as_str(self) -> &'static str {
        match self {
            AgeBand::Minor => "minor",
            AgeBand::Adult => "adult",
            AgeBand::Unknown => "unknown",
        }
    }
}

/// Parse an age **band** out of an age `attestation_type` token. Splits on
/// `':'` and recognizes exactly `adult` → [`AgeBand::Adult`] and `minor` →
/// [`AgeBand::Minor`] as a segment; returns `None` if neither is present.
///
/// v11.9.0 (CIRISPersist#309, CC 3.4.13 Q1): the 4-band vocabulary now rides
/// the `{band}` slot too — `under_13` / `13_15` / `16_17` all coarsen to
/// [`AgeBand::Minor`] (they are minors on the binary wire predicate), while
/// `adult` stays [`AgeBand::Adult`]. The binary predicate is UNCHANGED on the
/// wire; the sub-band tokens are simply recognized as `minor` here so the CC
/// 3.2 steward-binding gate keeps working when a producer stamps a finer
/// band. See [`parse_age_band_fine_token`] for the finer resolution.
fn parse_age_band_token(attestation_type: &str) -> Option<AgeBand> {
    parse_age_band_fine_token(attestation_type).map(AgeBandFine::coarsen)
}

/// v11.9.0 (CIRISPersist#309, CC 3.4.13 Q1) — parse the finer [`AgeBandFine`]
/// out of an age `attestation_type` token. Splits on `':'` and recognizes
/// exactly one of the four bands (`under_13` / `13_15` / `16_17` / `adult`)
/// PLUS the coarse `minor` token (→ [`AgeBandFine::Under13`], the most
/// protective minor band — a bare `minor` carries no finer grain, so it
/// resolves to the fail-secure floor). Returns `None` if no recognized band
/// segment is present, or if the token is malformed (carries more than one
/// distinct band).
fn parse_age_band_fine_token(attestation_type: &str) -> Option<AgeBandFine> {
    let mut found: Option<AgeBandFine> = None;
    for seg in attestation_type.split(':') {
        let b = match seg {
            band::UNDER_13 => AgeBandFine::Under13,
            band::EARLY_TEEN_13_15 => AgeBandFine::EarlyTeen13_15,
            band::OLDER_TEEN_16_17 => AgeBandFine::OlderTeen16_17,
            band::ADULT => AgeBandFine::Adult,
            // A coarse `minor` token has no sub-grain → the most protective
            // minor band (fail-secure). Coarsens back to `Minor`.
            band::MINOR => AgeBandFine::Under13,
            _ => continue,
        };
        match found {
            None => found = Some(b),
            // Defensive: a malformed token carrying two DISTINCT bands → no
            // clean band. (`minor` + `under_13` both → Under13 is consistent.)
            Some(prev) if prev != b => return None,
            Some(_) => {}
        }
    }
    found
}

/// v62.0.0 (K2-fix20; CC 3.5.1 rule 3, ruled 2026-11-20) — **the ONE
/// same-signer same-instant tie-break** of the current band: when one
/// signer holds two age rows with the same `asserted_at`, the row with the
/// LOWEST `attestation_id` is that signer's current row, whatever its band
/// (CC 3.5.1 rule 3 has no protective exception). `attestation_id` of an
/// edition-2 row is the lowercase hex of its 32-byte row id
/// (`edition2::names::RowId::hex`: SHA-256 over
/// `CDE(["CEG-row/2", type, family, sub, author, payload])`, CC 2.6.1.3), so
/// this `str` comparison is the byte-wise comparison of the digests, done
/// here in Rust over the fetched text on every backend (no collation). If a
/// protective tie-break is ever written into the text, it changes HERE only.
fn same_instant_tie_replaces(
    candidate: &super::types::Attestation,
    current: &super::types::Attestation,
) -> bool {
    candidate.attestation_id < current.attestation_id
}

/// Every row about `k` (`attested_key_id == k`), newest first
/// (`asserted_at` DESC), walked in pages: a claim token rides either the
/// `scores` dimension or the legacy type slot (`row_type::claim_token`), so
/// no one narrowing holds both shapes. The retractions naming them are rows
/// about `k` too.
async fn age_rows_about(
    directory: &dyn FederationDirectory,
    k: &str,
) -> Result<Vec<super::types::Attestation>, Error> {
    let mut rows = Vec::new();
    let mut pages = AttestationQuery::to(k, FOLD_PAGE).pages();
    while let Some(page) = pages.next(directory).await? {
        rows.extend(page);
    }
    Ok(rows)
}

/// v62.0.0 (K2-fix14) — the assurance level of a witness token
/// (`age_assurance:{level}:…`), ascending confidence (CC 3.4.11 "self <
/// provider < government"): `government` = 2, anything else = 1 (a
/// `provider` row; an unregistered level is refused at the door, and a
/// legacy row is read at the lowest witness rank).
fn assurance_level_rank(token: &str) -> u8 {
    match token.split(':').nth(1) {
        Some("government") => 2,
        _ => 1,
    }
}

/// v62.0.0 (K2-fix15; CC 3.4.11 "the reading", CC 3.5.1: between one
/// holder's own rows the newest stands) — **own-series newest-wins for the
/// CURRENT band.** `true`: before the read-union, each signer's age rows
/// collapse to that signer's newest live, unretracted row: a subject's newer
/// self-declaration replaces its older one, and a witness's newer assurance
/// replaces its own earlier one. The lowering rule and the tie-to-minor rule
/// then apply only ACROSS different signers' current rows. A self-declared
/// `adult` still raises nothing. CC 3.4.11 / 3.5.1; confirmed 2026-11-20;
/// rc22 states it.
///
/// A compile-time constant on purpose: no runtime flag or env var, so two
/// nodes running one build never disagree. It governs the current-band
/// reads only ([`age_band`], [`age_band_fine`], [`age_band_as_of`], the
/// walk's suspension arm). The MINOR-VOID rule ([`duty_edge_void_for_minor`])
/// is a property of the appointment's history and never reads the collapsed
/// view: a minor row held, live or retracted, superseded or not, counts.
pub const AGE_OWN_SERIES_NEWEST_WINS: bool = true;

/// v62.0.0 (K2-fix14, K2-fix15) — the age rows of `rows` that take part in
/// the current band, each with its claim token and parsed band.
///
/// A row is a CANDIDATE when it `exists` at the instant read (asserted by
/// it), is not in `retired`, carries a recognised band of one of the two
/// age prefixes, and is not a self-emitted witness row (CC 3.4.11 read-side
/// defense-in-depth, v13.0.0 CIRISPersist#368).
///
/// Under [`AGE_OWN_SERIES_NEWEST_WINS`] (CC 3.5.1) each signer's NEWEST
/// candidate is that signer's current row (chosen by `asserted_at`, never by
/// position; a tie at one instant goes to the lowest `attestation_id`, CC
/// 3.5.1 rule 3, `same_instant_tie_replaces`), and it
/// supersedes the older ones FOR GOOD: if it is not `unexpired`, the signer
/// has NO current row, and an older row never comes back (age only
/// increases: an expired newer `minor` must not resurrect an `adult` the
/// same witness corrected, nor an expired `adult` proof re-minor someone).
/// A RETRACTED row is different: a retraction un-says it, so it is no
/// candidate and the signer's next-newest non-retracted row is current.
///
/// With the const `false`, every candidate that is `unexpired` takes part
/// (the K2-fix14 reading).
fn current_age_rows<'r>(
    rows: &'r [super::types::Attestation],
    retired: &std::collections::HashSet<String>,
    exists: impl Fn(&super::types::Attestation) -> bool,
    unexpired: impl Fn(&super::types::Attestation) -> bool,
) -> Vec<(&'r super::types::Attestation, &'r str, AgeBandFine)> {
    let candidates = rows.iter().filter_map(|r| {
        if !exists(r) || retired.contains(&r.attestation_id) {
            return None;
        }
        let at = super::row_type::claim_token(r)?;
        if at.starts_with("age_assurance:") {
            if r.attesting_key_id == r.attested_key_id {
                return None;
            }
        } else if !at.starts_with("age_self_declared:") {
            return None;
        }
        let b = parse_age_band_fine_token(at)?;
        Some((r, at, b))
    });
    if !AGE_OWN_SERIES_NEWEST_WINS {
        return candidates.filter(|(r, _, _)| unexpired(r)).collect();
    }
    let mut newest: std::collections::BTreeMap<
        &'r str,
        (&'r super::types::Attestation, &'r str, AgeBandFine),
    > = std::collections::BTreeMap::new();
    for (r, at, b) in candidates {
        let replace = match newest.get(r.attesting_key_id.as_str()) {
            None => true,
            Some((cur, _, _)) => {
                r.asserted_at > cur.asserted_at
                    || (r.asserted_at == cur.asserted_at && same_instant_tie_replaces(r, cur))
            }
        };
        if replace {
            newest.insert(r.attesting_key_id.as_str(), (r, at, b));
        }
    }
    // The supersession is permanent: an expired current row leaves its
    // signer with none.
    newest
        .into_values()
        .filter(|(r, _, _)| unexpired(r))
        .collect()
}

/// v62.0.0 (K2-fix14; CC 3.4.11 read-union, CC 3.4.13 fail-secure) — **the
/// ONE band resolution** over `rows`: each signer's current row
/// (`current_age_rows`: the rows that `exists`, not `retired`, collapsed per
/// signer, then dropped if not `unexpired`):
///
/// 0. v62.0.0 (K2-fix15) — the rows are each signer's CURRENT row
///    ([`AGE_OWN_SERIES_NEWEST_WINS`], `current_age_rows`), so rules 1 and 2
///    compare DIFFERENT signers; within one signer's series the newest
///    stands.
/// 1. **Witness rung** (`age_assurance:*`, not self-emitted): the HIGHEST
///    assurance level among the witnesses' current rows wins (government >
///    provider); at that level, disagreeing bands of different witnesses
///    resolve to the most protective (a `minor` band over `adult`; among
///    minor sub-bands the lowest).
/// 2. **Self rung** (`age_self_declared:*`): the subject's CURRENT
///    declaration, if a MINOR band, LOWERS the reading and never raises it,
///    whatever the witnesses say; a self-declared `adult` is ignored (the
///    one-way ratchet), and as the subject's current row it replaces an
///    older self-declared minor.
/// 3. No usable row: [`AgeBandFine::Unknown`].
///
/// Before K2-fix14 the newest witness row won outright and any witness row
/// silenced the self rung (K2-fix11 relied on it: "assured always outranks
/// self"); CC 3.4.11 says otherwise.
fn band_fine_of_rows(
    rows: &[super::types::Attestation],
    retired: &std::collections::HashSet<String>,
    exists: impl Fn(&super::types::Attestation) -> bool,
    unexpired: impl Fn(&super::types::Attestation) -> bool,
) -> AgeBandFine {
    let mut witness: Option<(u8, AgeBandFine)> = None;
    let mut self_minor: Option<AgeBandFine> = None;
    for (_, at, b) in current_age_rows(rows, retired, exists, unexpired) {
        if at.starts_with("age_assurance:") {
            let level = assurance_level_rank(at);
            witness = Some(match witness {
                Some((l, cur)) if l > level => (l, cur),
                Some((l, cur)) if l == level && cur.protection_rank() <= b.protection_rank() => {
                    (l, cur)
                }
                _ => (level, b),
            });
        } else if b.is_minor()
            && self_minor.is_none_or(|cur| b.protection_rank() < cur.protection_rank())
        {
            // The self rung (`current_age_rows` yields only the two prefixes).
            self_minor = Some(b);
        }
    }
    match (witness.map(|(_, b)| b), self_minor) {
        (Some(w), Some(s)) if w.protection_rank() < s.protection_rank() => w,
        (_, Some(s)) => s,
        (Some(w), None) => w,
        (None, None) => AgeBandFine::Unknown,
    }
}

/// v62.0.0 (K2-fix14; CC 3.2 rc21 + CC 4.5.4 as ruled for rc22) — **the
/// standing of the duty edge `edge` onto T**, as the duty walk counts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DutyEdgeStanding {
    /// Not a duty edge, or a duty edge that counts.
    Counted,
    /// VOID (`minor_appointment_void`, [`duty_edge_void_for_minor`]): a minor
    /// row about T is held and no assured-adult proof is dated before
    /// `edge`'s `asserted_at`. A property of the edge, fixed by the held rows
    /// and two `asserted_at` values: it never seats and is never revived.
    Void,
    /// SUSPENDED: not void, but T's band RESOLVES `minor` FROM AN AGE ROW
    /// ([`age_band_as_of`] at the walk's instant). Not counted while that
    /// reading stands; counted again, with no re-appointment, once the
    /// minor row is retracted or outranked by a higher-level adult row. A
    /// person with NO age row is never suspended (the band is `Unknown`,
    /// not the CC 3.4.11 `under_13` default: Eric's ruling, rc22 4.5.4).
    Suspended,
}

/// v62.0.0 (K2-fix11, K2-fix14) — does `edge` (a `delegates_to`) carry a
/// duty of the duty set in force for its `community_id`
/// (`admission::duty_set_in_force`, matched by `admission::is_duty_scope`)?
/// Reads the community record (`key:<community_id>`) unless every scope is
/// `infra:*`.
async fn is_duty_edge(
    directory: &dyn FederationDirectory,
    edge: &super::types::Attestation,
) -> Result<bool, Error> {
    use super::admission::{delegation_scope_set, duty_set_in_force, is_duty_scope};
    if edge.attestation_type != super::types::attestation_type::DELEGATES_TO {
        return Ok(false);
    }
    let scopes = delegation_scope_set(&edge.attestation_envelope);
    // Only an `infra:*` (or empty) scope set skips the community read: no
    // record can make an `infra:*` scope a duty.
    if scopes
        .iter()
        .all(|s| s.starts_with(super::types::delegation_scope::INFRA_PREFIX))
    {
        return Ok(false);
    }
    let community_id = edge
        .attestation_envelope
        .get("community_id")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let duties = duty_set_in_force(directory, community_id).await?;
    Ok(scopes.iter().any(|s| is_duty_scope(s, &duties)))
}

/// v62.0.0 (K2-fix16; pending Eric — CC recommends `false`) — **does a
/// RETRACTED assured-adult proof dated before D still lift the void?**
/// `true` (today's behaviour): yes, a held proof counts whether or not its
/// witness withdrew it. `false` (the CC recommendation): no — a witness
/// withdrawing an adult assurance puts the adult fact itself in doubt, so
/// the rule fails toward protecting a possible minor. One compile-time
/// constant, no runtime flag: two nodes on one build never disagree. The
/// pure table `i2047_void_rule_table` witnesses BOTH values through
/// `void_over_rows_with`. Model: CIRISKernel MinorVoid.tla's
/// `RETRACTED_ADULT_LIFTS` (`TRUE` today; `FALSE` in
/// `MinorVoid_retracted_adult`).
pub const RETRACTED_ADULT_PROOF_LIFTS_VOID: bool = true;

/// The void rule, the switch passed in (so a table can witness both
/// values). D (`edge`, `d` = its `asserted_at`) is void iff
///
/// 1. a minor-band row about T is held (an assurance rung, not
///    self-emitted, or a self-declaration), whatever its liveness,
///    retraction or supersession (CC 3.2 "live or retracted"; the
///    own-series newest-wins of the CURRENT band never applies here); AND
/// 2. no ASSURED-adult row (`age_assurance:*` parsing to adult, not
///    self-emitted) has `asserted_at < d` — expired or not; a RETRACTED one
///    (named in `retired`) counts only when `retracted_adult_lifts`.
///
/// It reads only held rows and two `asserted_at` values (no clock, no
/// expiry), so it is order-independent and node-agreeing; and it is
/// MONOTONE in `d`: the set of proofs dated before `d` only grows as `d`
/// grows, so an earlier (backdated) D can only be void.
fn void_over_rows_with(
    edge: &super::types::Attestation,
    rows: &[super::types::Attestation],
    retired: &std::collections::HashSet<String>,
    retracted_adult_lifts: bool,
) -> bool {
    let d = edge.asserted_at;
    let mut minor = false;
    let mut adult_before = false;
    for r in rows {
        let Some(token) = super::row_type::claim_token(r) else {
            continue;
        };
        if token.starts_with("age_assurance:") {
            if r.attesting_key_id == r.attested_key_id {
                continue;
            }
            match parse_age_band_token(token) {
                Some(AgeBand::Minor) => minor = true,
                Some(AgeBand::Adult)
                    if r.asserted_at < d
                        && (retracted_adult_lifts || !retired.contains(&r.attestation_id)) =>
                {
                    adult_before = true;
                }
                _ => {}
            }
        } else if token.starts_with("age_self_declared:")
            && parse_age_band_token(token) == Some(AgeBand::Minor)
        {
            minor = true;
        }
    }
    minor && !adult_before
}

// ──────────────────────────────────────────────────────────────────────────
// The host-edge read (62.0.5; the self-declared age band, CC 3.4.11)
// ──────────────────────────────────────────────────────────────────────────

/// The refusal token of an age-band read whose caller is not the subject:
/// a band is read about oneself only.
pub const READ_NOT_SUBJECT: &str = "age_band_read_not_subject";

/// The refusal token of an age-band read whose caller is not this node's
/// owner (an unowned node has no one to answer).
pub const READ_NOT_OWNER: &str = "age_band_read_not_owner";

/// The ids of `rows` a retraction among them retires: a `withdraws` or
/// `recants` composer filed about `k` that names the row and is signed by the
/// subject (its own declaration) or by the row's own attester (a witness its
/// own verdict).
async fn retired_age_rows(
    directory: &dyn FederationDirectory,
    k: &str,
    rows: &[super::types::Attestation],
) -> Result<std::collections::HashSet<String>, Error> {
    let ids: Vec<String> = rows.iter().map(|r| r.attestation_id.clone()).collect();
    if ids.is_empty() {
        return Ok(std::collections::HashSet::new());
    }
    let by_id: std::collections::HashMap<&str, &super::types::Attestation> = rows
        .iter()
        .map(|r| (r.attestation_id.as_str(), r))
        .collect();
    let mut retired = std::collections::HashSet::new();
    for c in directory
        .list_composers_referencing_any(&ids, Some(k), None)
        .await?
    {
        if c.attestation_type != super::types::attestation_type::WITHDRAWS
            && c.attestation_type != super::types::attestation_type::RECANTS
        {
            continue;
        }
        for id in &ids {
            let Some(row) = by_id.get(id.as_str()) else {
                continue;
            };
            let names = c.attestation_envelope.to_string().contains(id.as_str());
            if names && (c.attesting_key_id == k || c.attesting_key_id == row.attesting_key_id) {
                retired.insert(id.clone());
            }
        }
    }
    Ok(retired)
}

/// **The finer age band of `k`, read now** (HOST EDGE, CC 2.7.9: no act is
/// judged, so the reading is taken at this node's own clock and means nothing
/// beyond this node). The CC 3.4.11 read-union over the rows about `k` that
/// are held, covering this instant and not retracted (`band_fine_of_rows`);
/// [`AgeBandFine::Unknown`] with no usable row. A self-declared adult is
/// ignored for raising (one-way ratchet) but, as the subject's current row,
/// replaces its older self-declared minor.
///
/// Unauthenticated: it answers about ANY key. A host that serves it to a
/// person goes through [`age_band_fine_for_owner`].
///
/// # Errors
/// Directory reads.
pub async fn age_band_fine(
    directory: &dyn FederationDirectory,
    k: &str,
) -> Result<AgeBandFine, Error> {
    super::edition2::fold::reads(super::edition2::fold::Dep::key(k));
    let now = crate::host::clock::now();
    let rows = age_rows_about(directory, k).await?;
    let retired = retired_age_rows(directory, k, &rows).await?;
    Ok(band_fine_of_rows(
        &rows,
        &retired,
        |r| r.asserted_at <= now,
        |r| r.expires_at.is_none_or(|exp| exp > now),
    ))
}

/// [`age_band_fine`] coarsened to the binary wire predicate.
///
/// # Errors
/// As [`age_band_fine`].
pub async fn age_band(directory: &dyn FederationDirectory, k: &str) -> Result<AgeBand, Error> {
    Ok(age_band_fine(directory, k).await?.coarsen())
}

/// **The self-declared band, served to the person's own owner session
/// only** (CC ruling 2026-12-04): answers when `caller == subject` AND
/// `caller` is `node`'s one owner (the kernel's seat-lane owner reading),
/// else refuses by name ([`READ_NOT_SUBJECT`], [`READ_NOT_OWNER`]). No read
/// by another's key id. `node` is this node's own identity reference; the
/// caller's authentication is the host's.
///
/// # Errors
/// [`Error::InvalidArgument`] carrying the refusal token; directory reads;
/// an owner reading that cannot conclude (rows not yet held).
pub async fn age_band_fine_for_owner(
    directory: &dyn FederationDirectory,
    node: &str,
    caller: &str,
    subject: &str,
) -> Result<AgeBandFine, Error> {
    if caller != subject {
        return Err(Error::InvalidArgument(format!(
            "{READ_NOT_SUBJECT}: a band is read about oneself only"
        )));
    }
    let owner = crate::ask::accord_root::owner_of(directory, node)
        .await
        .map_err(|e| Error::Backend(format!("age_band_fine: owner of the node: {e}")))?
        .owner;
    if owner.as_deref() != Some(caller) {
        return Err(Error::InvalidArgument(format!(
            "{READ_NOT_OWNER}: only this node's owner reads its band"
        )));
    }
    self_declared_band_fine(directory, subject).await
}

/// v62.0.5 — **the subject's own self-declared band, read now** over the
/// edition-2 rows held about `subject` (CC 3.4.11 self rung; CC 3.5.1: within
/// one holder's own series the newest stands). The candidates are the
/// `scores` rows about `subject` SIGNED BY `subject` whose dimension is
/// `age_self_declared:band:{band}:v1`, asserted by now and not withdrawn. The
/// newest (by `asserted_at`; a tie goes to the lowest row id) is the current
/// row and supersedes the older ones for good: expired, it leaves none
/// ([`AgeBandFine::Unknown`]). A self-declared `adult` raises nothing and
/// reads `Unknown`. No witness row is read here: this is the answer the
/// person's own session is given, not the policy reading of another's key.
///
/// # Errors
/// Directory reads; a withdrawal of a candidate whose own past is not held
/// yet (the reading waits, it does not guess).
pub async fn self_declared_band_fine(
    directory: &dyn FederationDirectory,
    subject: &str,
) -> Result<AgeBandFine, Error> {
    use crate::ask::rows::{self, Loaded};
    let read = |e: rows::Error| Error::Backend(format!("age_self_declared: {e}"));
    let now = crate::host::clock::now().timestamp_millis();
    let mut newest: Option<(i64, crate::present::Id, AgeBandFine, Option<u64>)> = None;
    for id in rows::rows_about(directory, subject).await.map_err(read)? {
        let Loaded::Row(r) = rows::load_row(directory, &id).await.map_err(read)? else {
            continue;
        };
        if r.sub != subject || r.signer != subject || r.row_type != "scores" {
            continue;
        }
        let Some(payload) = r.payload.as_ref() else {
            continue;
        };
        let Some(dim) = payload.get_text("dimension").and_then(|v| v.as_text()) else {
            continue;
        };
        if !dim.starts_with("age_self_declared:band:") || r.asserted_at_ms > now {
            continue;
        }
        let Some(band) = parse_age_band_fine_token(dim) else {
            continue;
        };
        match crate::ask::withdrawals::withdrawn_held(directory, &r)
            .await
            .map_err(read)?
        {
            Ok(None) => {}
            Ok(Some(_)) => continue,
            Err(_) => {
                return Err(Error::Backend(format!(
                    "age_self_declared: a withdrawal of row {} cannot be read yet",
                    r.id.hex()
                )))
            }
        }
        let expires = match payload.get_text("expires_at") {
            Some(ciris_verify_core::cde::Value::Uint(u)) => Some(*u),
            _ => None,
        };
        let newer = newest.as_ref().is_none_or(|(at, cur, _, _)| {
            r.asserted_at_ms > *at || (r.asserted_at_ms == *at && r.id < *cur)
        });
        if newer {
            newest = Some((r.asserted_at_ms, r.id, band, expires));
        }
    }
    Ok(match newest {
        Some((_, _, band, expires))
            if band != AgeBandFine::Adult
                && expires.is_none_or(|e| i64::try_from(e).is_ok_and(|e| e > now)) =>
        {
            band
        }
        _ => AgeBandFine::Unknown,
    })
}
