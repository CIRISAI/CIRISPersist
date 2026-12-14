//! v36.0.0 (CIRISPersist#552) — **the scores-plane READ LOG, and the
//! marginal-pinning feasibility program that keeps a future redaction honest.**
//!
//! # This module is what is left of #552 after the floor ruled
//!
//! #552 proposed a **read gate**: refuse `caller == subject` on the scores
//! plane when the caller is agent-class, so that an autonomous system could
//! not fetch its own scoreboard (CIRISOntology axiomology §6, *"a system is
//! never shown its own score"*).
//!
//! CIRISConstitution ratified **CC 3.4.5** and **refused that gate**, with four
//! independently sufficient findings recorded in-clause:
//!
//! 1. **The categories are not disjoint.** CC requires composed outputs to be
//!    filed as rows (`capacity:composite` is a normative `capacity:*`
//!    emission), so "rows yes, compositions no" has no referent.
//! 2. **The permitted read contains the withheld quantity.** `score` and
//!    `confidence` are REQUIRED envelope members and
//!    [`AttestationFilter::confidence_floor`](crate::read::AttestationFilter::confidence_floor)
//!    filters on the withheld field itself — a bounded binary search (~30
//!    queries) recovers the weight exactly.
//! 3. **Redaction and verifiability are exclusive.** A score-redacted row is
//!    unverifiable under the CC 2.6 JCS contract, and a subject that cannot
//!    verify what is filed about it is *structurally* less able to contest it.
//! 4. **The gate has no enforceable operand.** `identity_type` is self-asserted
//!    and optional, and CC 3.2 makes a steward-binding MANDATORY for every
//!    scored agent — so a class-keyed rule would not withhold the band, **it
//!    would relocate it to the agent's owner.**
//!
//! What is ratified instead is the **composition-context rule**: the
//! anti-Goodhart property binds at the **inference loop**, not the read
//! surface. Enforcement is *trace audit with provenance tagging, never
//! refusal*, and CC states explicitly that **no substrate read gate may be
//! claimed as the enforcement point**. The shipped persist read surface is
//! conformant as-is.
//!
//! So: **nothing here refuses anything.** If you are reading this module
//! looking for the place to add the caller-versus-subject check, the answer is
//! that it was tried, adjudicated, and killed four ways; the mechanism lives
//! at CIRISAgent#983, where the loop actually closes.
//!
//! # What persist owes instead, and what this module is
//!
//! Two things.
//!
//! **1. A read log at both sites** — `list_scores` and `resolve_scores`, one
//! shared plan each that every backend runs (v61, CIRISPersist#934). [`log_scores_read`] records the caller
//! key id (or the literal [`UNAUTHENTICATED_CALLER`]), the subject filter, the
//! dimension filter, whether a `confidence_floor` was supplied, and the
//! timestamp. It is what makes trace audit *possible* at the substrate: the
//! composition-context rule is enforced by auditing traces, and a read that
//! left no trace cannot be audited.
//!
//! **2. The marginal-pinning feasibility program** ([`feasible_bands`]) as a
//! LIVE CI test rather than a one-time analysis — the AV-77 lesson kept. See
//! [`FEDERATION_READ_PREDICATE_REDACTED`] and the module's `tests` for what it
//! proves, which turned out to be sharper than the ask.
//!
//! # The log is a LOG. It is not a gate, and it must never become one
//!
//! [`log_scores_read`] returns `()`. It cannot refuse, it cannot fail, and it
//! takes no decision. That is deliberate to the point of being the design:
//! a fallible read log is a read gate wearing a different noun, and CC 3.4.5
//! forbids the substrate from being the enforcement point. If a future change
//! gives this function a `Result`, that change is re-opening a question the
//! floor has already closed.
//!
//! It also means the log **cannot be the reason a read fails**, which is the
//! property that lets it sit as the first statement in every door — ahead of
//! the argument validation, ahead of the scope resolution — so that a REFUSED
//! read is logged exactly like an admitted one. A log that only sees successful
//! reads is blind to precisely the reads an auditor most wants to see.
//!
//! # Why `tracing`, and not a table
//!
//! This is the one judgement call the ruling left open, so it is recorded here
//! rather than in a commit message. The read log is **emitted to `tracing`**,
//! not persisted to a migration-backed table. Five reasons, in descending
//! order of how much they would have hurt:
//!
//! 1. **CC's own word is "trace audit."** The ratified enforcement mechanism is
//!    *"trace audit with provenance tagging"*. A trace sink is the named
//!    artifact; a table is a different one that would then need its own
//!    argument.
//! 2. **A durable read log is a new surveillance corpus, and a worse one than
//!    the gate that was refused.** A `(caller, subject, dimension, when)` table
//!    is a permanent, queryable record of *who asked about whom* — a
//!    higher-sensitivity corpus than the scores it audits, and one that would
//!    itself fall under CC's read rules, consent, and revocation. #552 was
//!    refused for adding read-side machinery; answering it by adding
//!    strictly more invasive read-side machinery would miss the ruling.
//! 3. **It would turn every read into a write.** `list_scores` is a
//!    consumer-tier read handle. Persisting from it means a read-only replica,
//!    a read-only transaction, or a quiesced store can no longer serve one —
//!    converting an availability property into a durability requirement for a
//!    row nobody has asked to query.
//! 4. **Doctrine would make it a scored row.** Everything persist saves is a
//!    CEG-native envelope; a persisted read event is therefore an attestation
//!    about the caller. That is a scoreboard about who reads scoreboards, and
//!    reading *it* is a scores-plane read, which the log must then log.
//! 5. **Nothing in the contract reads it back.** The acceptance criteria name
//!    an entry's existence and its content. They name no read surface, no
//!    cursor, no retention policy, and no operator query — and a durable table
//!    with no reader is an unbounded write amplification on a hot path in
//!    exchange for nothing.
//!
//! The cost of this choice, stated plainly so it is not discovered later: a
//! deployment that does not configure a `tracing` subscriber retains nothing.
//! That is the correct place for the decision — retention of an audit trace is
//! an operator's policy, and persist's obligation is to *emit at every site,
//! without exception*, which is what the parity witnesses hold it to.

use chrono::{DateTime, Utc};

use crate::read::{AttestationFilter, ConfidenceBand};

/// **The literal recorded as the caller when there is no caller.**
///
/// The scores read surface takes `caller_occurrence_key_id: Option<String>` at
/// the FFI seam, which the wrapper flattens to `&str` with `unwrap_or_default`
/// — so an absent caller and an empty caller arrive identically, and both mean
/// *unauthenticated*: [`caller_scope_from_directory`](crate::scope::caller_scope_from_directory)
/// resolves them to the broad-tier-only scope.
///
/// **That path is SANCTIONED, not a defect.** An anonymous broad-tier read is a
/// legitimate use of the surface. What would be a defect is an anonymous read
/// that the log does not see — a read nobody can attribute is exactly the read
/// an audit exists to find — so the `None` path is logged *as*
/// `unauthenticated` rather than skipped, and
/// `tests::the_none_caller_path_is_logged_as_unauthenticated` is the witness
/// pinning that specific behaviour.
pub const UNAUTHENTICATED_CALLER: &str = "unauthenticated";

/// Which of the two scores-plane read doors emitted a log entry.
///
/// A closed enum rather than a `&str` parameter, so a seventh site cannot be
/// added with a misspelled name, and so the parity witnesses can compare a
/// value rather than a string a caller chose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScoresReadSite {
    /// [`FederationDirectory::list_scores`](crate::federation::FederationDirectory::list_scores)
    /// — the ordered subject+dimension timeline seek.
    ListScores,
    /// [`FederationDirectory::resolve_scores`](crate::federation::FederationDirectory::resolve_scores)
    /// — the composed verdict.
    ResolveScores,
}

impl ScoresReadSite {
    /// The token recorded in the log entry's `site` field.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            ScoresReadSite::ListScores => "list_scores",
            ScoresReadSite::ResolveScores => "resolve_scores",
        }
    }
}

/// One scores-plane read log entry, as a value.
///
/// Built by [`ScoresReadLogRecord::new`] and emitted by [`log_scores_read`].
/// It exists as a named struct rather than an inline `tracing::info!` argument
/// list for one reason: the three backends must emit **the same entry for the
/// same read**, and the only way to hold six call sites to that is for all six
/// to construct the entry through one constructor whose output a differential
/// witness can compare field by field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScoresReadLogRecord {
    /// Which door — [`ScoresReadSite::as_str`].
    pub site: &'static str,
    /// The caller's occurrence key id, or [`UNAUTHENTICATED_CALLER`] when the
    /// caller is absent or empty.
    pub caller_key_id: String,
    /// The filter's subject axes, canonically rendered — see
    /// [`ScoresReadLogRecord::render_subject_filter`].
    pub subject_filter: String,
    /// The filter's dimension axes, canonically rendered — see
    /// [`ScoresReadLogRecord::render_dimension_filter`].
    pub dimension_filter: String,
    /// Whether the caller supplied a
    /// [`confidence_floor`](crate::read::AttestationFilter::confidence_floor).
    ///
    /// **The flag, never the value.** CC 3.4.5 finding 2 is that
    /// `confidence_floor` is a ~30-query binary-search oracle over the withheld
    /// weight; recording the successive *values* would reproduce that oracle
    /// inside the audit log, which is a strictly worse place for it to live
    /// than the read surface (the log outlives the query). Recording the flag
    /// is what an auditor actually needs — a binary search is visible as a run
    /// of floor-bearing reads from one caller against one subject, and that
    /// pattern is exactly what these five fields make legible.
    pub confidence_floor_supplied: bool,
    /// When the read was served.
    pub at: DateTime<Utc>,
}

impl ScoresReadLogRecord {
    /// Build the entry for one read.
    ///
    /// `caller_occurrence_key_id` is the raw value the door received; empty
    /// becomes [`UNAUTHENTICATED_CALLER`] here, once, so no site can spell that
    /// substitution differently.
    #[must_use]
    pub fn new(
        site: ScoresReadSite,
        caller_occurrence_key_id: &str,
        filter: &AttestationFilter,
        at: DateTime<Utc>,
    ) -> Self {
        let caller = if caller_occurrence_key_id.trim().is_empty() {
            UNAUTHENTICATED_CALLER.to_owned()
        } else {
            caller_occurrence_key_id.to_owned()
        };
        ScoresReadLogRecord {
            site: site.as_str(),
            caller_key_id: caller,
            subject_filter: Self::render_subject_filter(filter),
            dimension_filter: Self::render_dimension_filter(filter),
            confidence_floor_supplied: filter.confidence_floor.is_some(),
            at,
        }
    }

    /// **The subject filter, canonically.**
    ///
    /// The scores plane has two subject axes and an auditor needs both:
    /// `subject_key_id` is the V106 `attestation_subjects` projection axis (the
    /// key a row is *about*), and `attested_key_id` / `attested_key_ids` is the
    /// key that was attested. `mem_scores_row_matches` and its SQL twins apply
    /// them independently, so recording only one would leave a whole shape of
    /// self-read invisible to the audit.
    ///
    /// Rendered as `subject=<id|->;attested=<id,id|->` with the attested set
    /// **sorted and deduplicated**, so that two callers issuing the same query
    /// with the ids in different orders produce byte-identical entries — which
    /// is what lets the three-backend differential witness compare literals,
    /// and what lets an auditor group a binary-search run by its subject.
    #[must_use]
    pub fn render_subject_filter(filter: &AttestationFilter) -> String {
        let subject = filter.subject_key_id.as_deref().unwrap_or("-");
        let mut attested: Vec<&str> = filter
            .attested_key_id
            .as_deref()
            .into_iter()
            .chain(filter.attested_key_ids.iter().map(String::as_str))
            .collect();
        attested.sort_unstable();
        attested.dedup();
        let attested = if attested.is_empty() {
            "-".to_owned()
        } else {
            attested.join(",")
        };
        format!("subject={subject};attested={attested}")
    }

    /// **The dimension filter, canonically.**
    ///
    /// Rendered as `exact=<dim|->;prefixes=<p,p|->`, prefixes sorted and
    /// deduplicated for the same reason [`Self::render_subject_filter`] sorts.
    ///
    /// The dimension is the axis that makes a read log worth keeping rather
    /// than a formality: [`feasible_bands`] shows that for a single-polarity
    /// family the *named dimension alone* determines the band, so "which
    /// dimension did this caller ask about" is, for those families, the same
    /// question as "what did this caller learn".
    #[must_use]
    pub fn render_dimension_filter(filter: &AttestationFilter) -> String {
        let exact = filter.dimension_exact.as_deref().unwrap_or("-");
        let mut prefixes: Vec<&str> = filter
            .dimension_prefixes
            .iter()
            .map(String::as_str)
            .collect();
        prefixes.sort_unstable();
        prefixes.dedup();
        let prefixes = if prefixes.is_empty() {
            "-".to_owned()
        } else {
            prefixes.join(",")
        };
        format!("exact={exact};prefixes={prefixes}")
    }
}

// ─────────────────────────────────────────────────────────────────────────
//  The marginal-pinning feasibility program (CC 3.4.5 acceptance criterion 3)
// ─────────────────────────────────────────────────────────────────────────

/// Which fold a feasibility question is asked under.
///
/// Not derived from the family: [`resolve_scores`](crate::federation::FederationDirectory::resolve_scores)
/// takes the composition `policy` from the **caller**, and
/// `federation::scores::resolve_policy` maps everything except an explicit
/// boolean-min id to the signed mean. So a caller may ask for either fold over
/// any family, and the program must answer for both — which is why
/// `boolean-via-score` families appear under [`Fold::SignedMean`] below and
/// `signed` families appear under [`Fold::BooleanMin`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fold {
    /// `mean(score × confidence)` — CC 4.4.2 default.
    SignedMean,
    /// `min(score)` — boolean-via-score.
    BooleanMin,
}

/// Every `(prefix, polarity)` pair in the vendored CC namespace registry —
/// [`registry::family_polarities`](crate::federation::namespace::registry::family_polarities),
/// the one parse of the column.
#[must_use]
pub fn vendored_family_polarities() -> Vec<(String, String)> {
    crate::federation::namespace::registry::family_polarities()
        .iter()
        .map(|(p, l)| (p.clone(), l.clone()))
        .collect()
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    /// v38.0.0 (CIRISPersist#724) — **the two vendored manifests must agree
    /// on polarity where both declare a family**, modulo a written
    /// divergence row. The registry (CC-generated at the pinned cut) and the
    /// supersets walk (a frozen hand-driven research artifact with no
    /// generator) each carry a per-family `polarity`; nothing ever
    /// cross-checked them, and `range_for_polarity` reads only the registry's
    /// answer — so a family the other manifest ranges NARROWER could make
    /// the marginal-pinning census under-report with no test able to see it.
    ///
    /// Subtractive-manifest discipline (the `KNOWN_AXIS_FUSIONS` shape, both
    /// directions): a NEW divergence reds until a human writes the row; a
    /// RESOLVED divergence reds until its row is deleted. Stems where either
    /// side declares multiple distinct leaf polarities are per-leaf by
    /// design and outside this gate's single-value comparison.
    ///
    /// Registry is the authority in every seeded row: it is the
    /// CC-generated artifact at the pinned cut, while the supersets walk
    /// predates the rc3 polarity column and recorded the CEG-0.3 reading —
    /// and its file may not be hand-edited (editing a generatorless walk
    /// forges a research artifact), so these rows resolve only via a new
    /// sanctioned walk.
    const KNOWN_POLARITY_DIVERGENCES: &[(&str, &str, &str)] = &[
        // (family stem, registry says, supersets walk says). Two hard value
        // conflicts with DIFFERENT numeric ranges under range_for_polarity —
        // the census reads the registry's answer, and these rows are why
        // that choice is now a checked fact instead of an accident:
        ("capacity_assurance:", "signed", "enumerated"),
        ("config:", "signed", "boolean-via-score"),
        // (`consent:` — "per-leaf (CC 3.3.1)" vs the walk's "per-leaf
        // (enumerated | signed | positive-only)" — left this gate at the v50.0.0
        // rc5 re-vendor (CIRISPersist#924): the registry now carries eight
        // `consent:*` rows with their own polarities, so the stem is no longer
        // single-valued on the registry side and falls outside the
        // single-value comparison, as a per-leaf family should.)
        // The walk marked these n/a before the rc3 registry landed real
        // labels — the CEG-0.3 vintage showing through:
        ("ownership:", "boolean-via-score", "n/a"),
        ("trace:", "signed", "n/a"),
        ("trace_summary:", "signed", "n/a"),
        ("trust:", "positive-only", "n/a"),
    ];

    #[test]
    fn the_two_vendored_manifests_agree_on_polarity_where_both_declare_724() {
        use crate::federation::namespace::registry::family_stem;
        use std::collections::{BTreeMap, BTreeSet};

        let mut registry: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (prefix, polarity) in super::vendored_family_polarities() {
            registry
                .entry(family_stem(&prefix).to_owned())
                .or_default()
                .insert(polarity);
        }
        let mut walk: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (prefix, polarity) in crate::federation::namespace::supersets::family_polarities() {
            walk.entry(family_stem(prefix).to_owned())
                .or_default()
                .insert(polarity);
        }

        let mut found: Vec<(String, String, String)> = Vec::new();
        for (stem, reg_vals) in &registry {
            let Some(walk_vals) = walk.get(stem) else {
                continue; // declared by one manifest only — not a divergence
            };
            if reg_vals.len() != 1 || walk_vals.len() != 1 {
                continue; // per-leaf polarity — outside the single-value gate
            }
            let (r, w) = (reg_vals.first().unwrap(), walk_vals.first().unwrap());
            if r != w {
                found.push((stem.clone(), r.clone(), w.clone()));
            }
        }

        let known: BTreeSet<(String, String, String)> = KNOWN_POLARITY_DIVERGENCES
            .iter()
            .map(|(s, r, w)| ((*s).to_owned(), (*r).to_owned(), (*w).to_owned()))
            .collect();
        let found: BTreeSet<_> = found.into_iter().collect();
        let new: Vec<_> = found.difference(&known).collect();
        let stale: Vec<_> = known.difference(&found).collect();
        assert!(
            new.is_empty(),
            "NEW cross-manifest polarity divergence(s) — write the row or fix the source:\n{new:#?}"
        );
        assert!(
            stale.is_empty(),
            "RESOLVED divergence(s) still pinned — delete the row(s):\n{stale:#?}"
        );
        assert!(
            !registry.is_empty() && !walk.is_empty(),
            "vacuous gate — one side read nothing"
        );
    }

    use super::*;
    use crate::federation::FederationDirectory;
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::{Arc, Mutex};

    // ─────────────────────────────────────────────────────────────────
    //  The tracing capture harness
    //
    //  This repo had no test that observes a `tracing` event before
    //  #552 — `tracing-subscriber` sat in `[dev-dependencies]` imported
    //  by nothing. The obvious alternative was a test-only sink inside
    //  `log_scores_read` that tests drain directly, and it is exactly
    //  the shape this repo keeps paying for: a double that observes the
    //  RECORD while the real emit goes unobserved, so deleting the
    //  `tracing::info!` and keeping the sink append stays green. So the
    //  witness subscribes to the real dispatcher and reads the real
    //  event. `the_witness_observes_the_tracing_emit_itself` proves the
    //  harness can see an event of the same shape, which is what makes a
    //  silent capture failure distinguishable from a genuinely absent
    //  log entry.
    // ─────────────────────────────────────────────────────────────────

    /// One captured event, as `field -> rendered value`.
    type Captured = BTreeMap<String, String>;

    #[derive(Default)]
    struct FieldVisitor(Captured);

    impl tracing::field::Visit for FieldVisitor {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0.insert(field.name().to_owned(), format!("{value:?}"));
        }
        // `record_str` and `record_bool` MUST be implemented rather than left
        // to their defaults: the default forwards to `record_debug`, which
        // renders a `&str` WITH surrounding quotes, and the witness literals
        // below are the unquoted values an operator's sink would see.
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.0.insert(field.name().to_owned(), value.to_owned());
        }
        fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
            self.0.insert(field.name().to_owned(), value.to_string());
        }
    }

    struct CaptureSubscriber {
        events: Arc<Mutex<Vec<Captured>>>,
    }

    impl tracing::Subscriber for CaptureSubscriber {
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// **The process-wide capture hub (CIRISPersist#940).** The first cut
    /// installed the capture subscriber as THIS THREAD's default and ran the
    /// doors on a current-thread runtime inside that scope. Under a full
    /// parallel `cargo test` the memory witness once captured `[]` — an event
    /// the door provably emits, unseen — and a parity witness that can report
    /// nothing under load is a check that fails toward noise. The hub is
    /// installed ONCE as the process's global default (nothing else in this
    /// crate sets one; a second attempt panics rather than capturing nothing),
    /// so the scores-plane events of every thread land here whatever thread a
    /// read runs on. Each witness tags its reads with a fresh id and reads
    /// back only the events carrying that tag, so concurrent witnesses never
    /// see each other's entries.
    fn hub() -> Arc<Mutex<Vec<Captured>>> {
        static HUB: std::sync::OnceLock<Arc<Mutex<Vec<Captured>>>> = std::sync::OnceLock::new();
        Arc::clone(HUB.get_or_init(|| {
            let events: Arc<Mutex<Vec<Captured>>> = Arc::new(Mutex::new(Vec::new()));
            tracing::subscriber::set_global_default(CaptureSubscriber {
                events: Arc::clone(&events),
            })
            .expect("the scores-plane capture hub must be this process's one global subscriber");
            events
        }))
    }

    /// A fresh tag for one witness's reads.
    fn fresh_tag() -> String {
        uuid::Uuid::new_v4().simple().to_string()[..8].to_owned()
    }

    /// Run `f`, then return the scores-plane events emitted since that carry
    /// `tag` in some field, in emission order, with the non-deterministic `at`
    /// field lifted out (returned separately so it can still be checked).
    fn capture<F: FnOnce()>(tag: &str, f: F) -> (Vec<Captured>, Vec<String>) {
        let h = hub();
        let start = h.lock().expect("capture lock").len();
        f();
        let raw: Vec<Captured> = h.lock().expect("capture lock")[start..]
            .iter()
            .filter(|e| e.values().any(|v| v.contains(tag)))
            .cloned()
            .collect();
        let mut stamps = Vec::new();
        let stripped = raw
            .into_iter()
            .map(|mut e| {
                stamps.push(e.remove("at").unwrap_or_default());
                e
            })
            .collect();
        (stripped, stamps)
    }

    /// A current-thread runtime for the exercised door. (With the hub as the
    /// global default the capture no longer depends on which thread a read
    /// logs from; a current-thread runtime is simply the cheapest.)
    fn block_on<F: std::future::Future>(fut: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current-thread runtime")
            .block_on(fut)
    }

    // ─────────────────────────────────────────────────────────────────
    //  The probe, and the hand-written witness literals
    // ─────────────────────────────────────────────────────────────────

    /// The `list_scores` probe filter. Deliberately exercises BOTH subject
    /// axes, BOTH dimension axes, duplicate ids across the singular and set
    /// forms, and an unsorted prefix list — so the canonical rendering is
    /// actually under test rather than incidentally correct. `tag` names
    /// the subject, which is how the hub tells this witness's reads apart.
    fn probe_filter(tag: &str) -> AttestationFilter {
        AttestationFilter {
            subject_key_id: Some(format!("subject_{tag}")),
            attested_key_id: Some("alpha_key".to_owned()),
            attested_key_ids: vec![
                "zeta_key".to_owned(),
                "alpha_key".to_owned(),
                "zeta_key".to_owned(),
            ],
            dimension_exact: Some("capacity:composite:v1".to_owned()),
            dimension_prefixes: vec!["trust:".to_owned(), "capacity:".to_owned()],
            confidence_floor: Some(0.25),
            ..AttestationFilter::default()
        }
    }

    /// The tagged `resolve_scores` probe: a bare filter but for the subject.
    fn resolve_probe_filter(tag: &str) -> AttestationFilter {
        AttestationFilter {
            subject_key_id: Some(format!("subject_{tag}")),
            ..AttestationFilter::default()
        }
    }

    /// HAND-WRITTEN. Never derived from `ScoresReadLogRecord`.
    fn expected_list_event(tag: &str) -> Captured {
        [
            ("message", "scores-plane read".to_owned()),
            ("site", "list_scores".to_owned()),
            ("caller_key_id", format!("caller_{tag}")),
            (
                "subject_filter",
                format!("subject=subject_{tag};attested=alpha_key,zeta_key"),
            ),
            (
                "dimension_filter",
                "exact=capacity:composite:v1;prefixes=capacity:,trust:".to_owned(),
            ),
            ("confidence_floor_supplied", "true".to_owned()),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect()
    }

    /// HAND-WRITTEN. The `None`-caller (unauthenticated) `resolve_scores`
    /// entry, over the tagged bare filter.
    fn expected_resolve_unauthenticated_event(tag: &str) -> Captured {
        [
            ("message", "scores-plane read".to_owned()),
            ("site", "resolve_scores".to_owned()),
            ("caller_key_id", "unauthenticated".to_owned()),
            (
                "subject_filter",
                format!("subject=subject_{tag};attested=-"),
            ),
            ("dimension_filter", "exact=-;prefixes=-".to_owned()),
            ("confidence_floor_supplied", "false".to_owned()),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect()
    }

    /// Drive both scores-plane doors on one backend. Results are discarded on
    /// purpose: what the read RETURNS is another surface's contract, and the
    /// log must be emitted whether the read succeeds, finds nothing, or is
    /// refused.
    async fn exercise(dir: &dyn FederationDirectory, tag: &str) {
        let _ = dir
            .list_scores(&format!("caller_{tag}"), probe_filter(tag), None, 10)
            .await;
        let _ = dir
            .resolve_scores(
                "",
                resolve_probe_filter(tag),
                "cc-4.4.2-signed-mean".to_owned(),
                false,
            )
            .await;
    }

    /// The per-backend assertion: two entries, in door order, byte-equal to
    /// the literals — and both timestamps parse as RFC-3339.
    fn assert_backend_entries(backend: &str, tag: &str, events: &[Captured], stamps: &[String]) {
        assert_eq!(
            events.len(),
            2,
            "({backend}) the scores plane must emit exactly one log entry per read \
             at each of its two doors; got {events:#?}"
        );
        assert_eq!(
            events[0],
            expected_list_event(tag),
            "({backend}) list_scores entry"
        );
        assert_eq!(
            events[1],
            expected_resolve_unauthenticated_event(tag),
            "({backend}) resolve_scores entry"
        );
        for s in stamps {
            chrono::DateTime::parse_from_rfc3339(s)
                .unwrap_or_else(|e| panic!("({backend}) log timestamp {s:?} is not RFC-3339: {e}"));
        }
    }

    // ── the three-backend differential parity witnesses ──────────────

    // ── the pure record rendering ────────────────────────────────────

    #[test]
    fn the_canonical_renderings_are_order_and_duplicate_stable() {
        let a = ScoresReadLogRecord::render_subject_filter(&probe_filter("key_552"));
        let reordered = AttestationFilter {
            attested_key_ids: vec![
                "alpha_key".to_owned(),
                "zeta_key".to_owned(),
                "alpha_key".to_owned(),
            ],
            ..probe_filter("key_552")
        };
        assert_eq!(a, ScoresReadLogRecord::render_subject_filter(&reordered));
        assert_eq!(a, "subject=subject_key_552;attested=alpha_key,zeta_key");

        let d = ScoresReadLogRecord::render_dimension_filter(&probe_filter("key_552"));
        assert_eq!(d, "exact=capacity:composite:v1;prefixes=capacity:,trust:");
        assert_eq!(
            ScoresReadLogRecord::render_dimension_filter(&AttestationFilter::default()),
            "exact=-;prefixes=-"
        );
    }

    #[test]
    fn the_confidence_floor_is_recorded_as_a_flag_never_a_value() {
        let with = ScoresReadLogRecord::new(
            ScoresReadSite::ListScores,
            "k",
            &AttestationFilter {
                confidence_floor: Some(0.7301),
                ..AttestationFilter::default()
            },
            chrono::Utc::now(),
        );
        assert!(with.confidence_floor_supplied);
        // CC 3.4.5 finding 2: the floor is a binary-search oracle over the
        // withheld weight. Recording successive VALUES would rebuild that
        // oracle inside the audit trail, where it outlives the query.
        let rendered = format!("{with:?}");
        assert!(
            !rendered.contains("0.7301"),
            "the log record must not carry the floor VALUE: {rendered}"
        );
    }

    // ─────────────────────────────────────────────────────────────────
    //  The site census, read FROM DISK
    //
    //  Mirrors `store::parity`, the `check_capacity_consent_admission`
    //  discipline: read the backend sources as text so the postgres
    //  arm is scanned under `--features sqlite` and under no features at
    //  all. The runtime witnesses above cannot do that — the postgres one
    //  needs a live database and the sqlite one a feature — so a site
    //  could lose its log call and stay green everywhere CI actually
    //  looks. This scan closes that, and the runtime witnesses keep this
    //  scan from being the only evidence, since a from-disk gate reads
    //  whatever is on disk WHILE IT RUNS and so fails toward a pass.
    // ─────────────────────────────────────────────────────────────────

    /// v61 (CIRISPersist#934, S4a) — both scores reads are one shared plan
    /// each; every backend's door is exactly that plan (`store::parity`'s
    /// `SHARED_DOORS`), so the plan file is the one site to scan.
    const SITES: [(&str, &str); 1] = [("shared plan", "src/federation/read_plan.rs")];

    /// Blank the CONTENT of comments and string literals, preserving byte
    /// length and line structure, so a commented-out call cannot read as live
    /// and a call name inside a SQL string cannot read as a call.
    fn strip(text: &str) -> String {
        #[derive(PartialEq)]
        enum S {
            Code,
            Line,
            Block(usize),
            Str,
            Chr,
        }
        let b = text.as_bytes();
        let mut out = vec![b' '; b.len()];
        let mut i = 0usize;
        let mut s = S::Code;
        while i < b.len() {
            if b[i] == b'\n' {
                out[i] = b'\n';
                if s == S::Line {
                    s = S::Code;
                }
                i += 1;
                continue;
            }
            match s {
                S::Code => {
                    if b[i] == b'/' && i + 1 < b.len() && b[i + 1] == b'/' {
                        s = S::Line;
                        i += 2;
                    } else if b[i] == b'/' && i + 1 < b.len() && b[i + 1] == b'*' {
                        s = S::Block(1);
                        i += 2;
                    } else if b[i] == b'"' {
                        s = S::Str;
                        i += 1;
                    } else if b[i] == b'\'' {
                        // A lifetime (`'a`, `'static`) is not a char literal.
                        let is_lifetime = i + 1 < b.len()
                            && (b[i + 1].is_ascii_alphabetic() || b[i + 1] == b'_')
                            && (i + 2 >= b.len() || b[i + 2] != b'\'');
                        if is_lifetime {
                            out[i] = b[i];
                            i += 1;
                        } else {
                            s = S::Chr;
                            i += 1;
                        }
                    } else {
                        out[i] = b[i];
                        i += 1;
                    }
                }
                S::Line => i += 1,
                S::Block(d) => {
                    if b[i] == b'/' && i + 1 < b.len() && b[i + 1] == b'*' {
                        s = S::Block(d + 1);
                        i += 2;
                    } else if b[i] == b'*' && i + 1 < b.len() && b[i + 1] == b'/' {
                        s = if d == 1 { S::Code } else { S::Block(d - 1) };
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                S::Str => {
                    if b[i] == b'\\' {
                        i += 2;
                    } else if b[i] == b'"' {
                        s = S::Code;
                        i += 1;
                    } else {
                        i += 1;
                    }
                }
                S::Chr => {
                    if b[i] == b'\\' {
                        i += 2;
                    } else if b[i] == b'\'' {
                        s = S::Code;
                        i += 1;
                    } else {
                        i += 1;
                    }
                }
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    /// The body of the single `async fn <name>(` in `stripped`, braces included.
    fn method_body(stripped: &str, name: &str, tag: &str) -> String {
        let needle = format!("async fn {name}(");
        let hits: Vec<usize> = stripped.match_indices(&needle).map(|(i, _)| i).collect();
        assert_eq!(
            hits.len(),
            1,
            "({tag}) expected exactly one `{needle}`; found {}",
            hits.len()
        );
        let b = stripped.as_bytes();
        let mut i = hits[0];
        while b[i] != b'{' {
            i += 1;
        }
        let (mut depth, mut j) = (0usize, i);
        loop {
            match b[j] {
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                _ => {}
            }
            j += 1;
        }
        stripped[i..=j].to_owned()
    }

    #[test]
    fn a_commented_out_log_call_does_not_read_as_live() {
        let src = "fn f() {\n    // log_scores_read(x);\n    /* log_scores_read(y); */\n    let s = \"log_scores_read(z)\";\n}\n";
        let stripped = strip(src);
        assert_eq!(
            stripped.matches("log_scores_read(").count(),
            0,
            "the stripper let a commented-out or quoted call read as live: {stripped}"
        );
        // ...but a real one still does.
        assert_eq!(
            strip("fn f() {\n    log_scores_read(a);\n}\n")
                .matches("log_scores_read(")
                .count(),
            1
        );
    }

    /// **The redaction token is RESERVED: declared, documented, and reached by
    /// nothing.** CC 3.4.5 declined to require redaction, so a wired redaction
    /// path would be shipping the thing the floor refused.
    #[test]
    fn the_redaction_token_is_reserved_and_unwired() {
        fn walk(dir: &std::path::Path, out: &mut Vec<(String, String)>) {
            let Ok(rd) = std::fs::read_dir(dir) else {
                return;
            };
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    walk(&p, out);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    if let Ok(t) = std::fs::read_to_string(&p) {
                        out.push((p.display().to_string(), t));
                    }
                }
            }
        }
        let mut sources = Vec::new();
        walk(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut sources,
        );
        assert!(
            sources.len() > 20,
            "the source walk collapsed ({} files) — this gate would pass vacuously",
            sources.len()
        );
        let hits: Vec<&String> = sources
            .iter()
            .filter(|(p, t)| {
                !p.ends_with("scores_read_audit.rs")
                    && (t.contains("FEDERATION_READ_PREDICATE_REDACTED")
                        || t.contains("federation_read_predicate_redacted"))
            })
            .map(|(p, _)| p)
            .collect();
        assert!(
            hits.is_empty(),
            "the redaction token is RESERVED and must stay unwired; CC 3.4.5 \
             refused the redaction it would switch on. Reached from: {hits:?}"
        );
    }

    // ─────────────────────────────────────────────────────────────────
    //  The marginal-pinning feasibility program
    // ─────────────────────────────────────────────────────────────────
}
