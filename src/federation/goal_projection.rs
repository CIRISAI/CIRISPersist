//! v60.0.0 (CIRISPersist#988 item 4; CC 3.1.9.7, CC 2.4.2,
//! CLM-silo-projection-rebuildable) — **the `goals` table is the projection
//! of the goal rows this node holds.**
//!
//! # The fold, per declaration
//!
//! A goal is its declaration `D` (a `scores` row on `goal:{scale}:v1`,
//! admitted by [`super::goal::check_goal_row_admission`]) and the structural
//! rows that name it:
//!
//! 1. **the head** — follow the amendment chain from `D`: at each link, the
//!    declarer's `supersedes` naming that link and carrying a well-formed goal
//!    body ([`chain_next`]); the §6.1 replay rule leaves at most one per link,
//!    and a tie is broken as §6.1 breaks it. The body projected is the head's;
//! 2. **the retractions** — the `withdraws` / `recants` naming `D` whose
//!    attester is entitled to retract it
//!    ([`retraction_entitled`](super::precedence::retraction_entitled)); the
//!    §6.1 [`precedence_winner`](super::precedence::precedence_winner) of
//!    them decides: a `recants` winner removes the goal (never mine), a
//!    `withdraws` winner retires it at its signed instant.
//!
//! The goal's id, declarer and `declared_at` are `D`'s; `attestation_id` and
//! `persist_row_hash` are the head's. Every column is a pure function of held
//! rows, so the table is byte-equal to its from-rows rebuild, and the order
//! rows arrive in never changes it: whichever row of a chain lands last, the
//! executor refolds the whole declaration ([`refold_goal`]) in that row's
//! transaction.
//!
//! # Who decides
//!
//! [`goal_to_refold`] (which declaration a put touches; read through the
//! directory in the shared plan), [`chain_next`] and [`fold_goal`] are the
//! whole decision. The backends' executors only read the declaration and the
//! rows naming each link, and write what [`fold_goal`] returns.

use super::goal::{canonicalize_goal_text, goal_body_of, GoalBody};
use super::types::{attestation_type, Attestation};

/// The longest amendment chain the fold follows (a bound on the reads one
/// refold makes; a chain past it projects the link reached).
pub const MAX_GOAL_CHAIN: usize = 256;

/// One `goals` row, as the fold writes it.
#[derive(Debug, Clone, PartialEq)]
pub struct GoalProjection {
    /// The declaration's id.
    pub goal_id: String,
    /// The declaration's attester.
    pub declared_by_key_id: String,
    /// The declaration's signed instant.
    pub declared_at: chrono::DateTime<chrono::Utc>,
    /// The head's body.
    pub body: GoalBody,
    /// The winning `withdraws`' signed instant.
    pub retired_at: Option<chrono::DateTime<chrono::Utc>>,
    /// The head's id.
    pub attestation_id: String,
    /// The head's `persist_row_hash`.
    pub persist_row_hash: String,
}

impl GoalProjection {
    /// `goal_text_canonical`.
    #[must_use]
    pub fn goal_text_canonical(&self) -> String {
        canonicalize_goal_text(&self.body.goal_text)
    }

    /// `meta_deliberation`, as the column stores it (JSON text).
    #[must_use]
    pub fn meta_deliberation(&self) -> Option<String> {
        self.body
            .meta_goal_alignment
            .deliberation_ref
            .as_ref()
            .map(|d| serde_json::json!(d).to_string())
    }

    /// The read type.
    #[must_use]
    pub fn to_goal(&self) -> super::goal::Goal {
        super::goal::Goal {
            goal_id: self.goal_id.clone(),
            declared_by_key_id: self.declared_by_key_id.clone(),
            declared_at: self.declared_at,
            goal_text: self.body.goal_text.clone(),
            scope: self.body.scope.clone(),
            meta_goal_alignment: self.body.meta_goal_alignment.clone(),
            score: self.body.score,
            retired_at: self.retired_at,
            attestation_id: self.attestation_id.clone(),
        }
    }
}

/// Is `row` a goal declaration (a `scores` row on the goal family with a
/// well-formed body)?
#[must_use]
pub fn is_goal_declaration(row: &Attestation) -> bool {
    row.attestation_type == attestation_type::SCORES && goal_body_of(row).is_some()
}

/// Is `c` an amendment of `decl`'s goal: its declarer's `supersedes`
/// carrying a well-formed goal body?
fn is_amendment_of(decl: &Attestation, c: &Attestation) -> bool {
    c.attestation_type == attestation_type::SUPERSEDES
        && c.attesting_key_id == decl.attesting_key_id
        && goal_body_of(c).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(min: i64) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::UNIX_EPOCH + chrono::Duration::minutes(min)
    }

    fn body(text: &str) -> serde_json::Value {
        serde_json::json!({
            "dimension": "goal:self:v1",
            "score": 0.5,
            "goal_text": text,
            "meta_goal_alignment": {"dimension": "justice", "rationale": "r"},
        })
    }

    fn row(id: &str, ty: &str, by: &str, env: serde_json::Value, t: i64) -> Attestation {
        Attestation {
            attestation_id: id.into(),
            attesting_key_id: by.into(),
            attested_key_id: by.into(),
            attestation_type: ty.into(),
            weight: None,
            asserted_at: at(t),
            expires_at: None,
            attestation_envelope: env,
            original_content_hash: "00".into(),
            scrub_signature_classical: "c2ln".into(),
            scrub_signature_pqc: None,
            scrub_key_id: by.into(),
            scrub_timestamp: at(t),
            pqc_completed_at: None,
            persist_row_hash: format!("h-{id}"),
            subject_key_ids: Vec::new(),
            withdraws_admission_rule: None,
            cohort_scope: "federation".into(),
            tier: crate::federation::types::attestation_tier::FEDERATION.into(),
            promoted_at: None,
            additional_scrubs: Vec::new(),
        }
    }

    fn naming(target: &str, mut env: serde_json::Value) -> serde_json::Value {
        env["references_attestation_id"] = serde_json::json!(target);
        env
    }

    fn retraction(target: &str, ty: &str) -> serde_json::Value {
        serde_json::json!({"kind": ty, "references_attestation_id": target})
    }

    /// I1177 (unit) — the fold: the head is the end of the declarer's
    /// amendment chain; a foreign or body-less supersedes is no link; an
    /// entitled `withdraws` retires at its instant; an entitled `recants`
    /// wins over it and removes the goal; an unentitled retraction is
    /// ignored; the result never depends on the order rows are listed in.
    #[test]
    fn i1177_the_fold_follows_the_chain_and_the_retractions() {
        let d = row("d", "scores", "alice", body("v0"), 0);
        let s1 = row("s1", "supersedes", "alice", naming("d", body("v1")), 1);
        let s2 = row("s2", "supersedes", "alice", naming("s1", body("v2")), 2);
        let foreign = row("sx", "supersedes", "mallory", naming("s1", body("vx")), 9);
        let bodyless = row(
            "sb",
            "supersedes",
            "alice",
            naming("s1", serde_json::json!({"kind": "supersedes"})),
            9,
        );
        let all = [
            d.clone(),
            s1.clone(),
            s2.clone(),
            foreign.clone(),
            bodyless.clone(),
        ];
        let naming_of = |id: &str| -> Result<Vec<Attestation>, ()> {
            Ok(all
                .iter()
                .filter(|r| {
                    crate::federation::precedence::is_structural_composer(&r.attestation_type)
                        && references_attestation_id_from_envelope(&r.attestation_envelope)
                            == Some(id)
                })
                .cloned()
                .collect())
        };
        let get = |id: &str| -> Result<Option<Attestation>, ()> {
            Ok(all.iter().find(|r| r.attestation_id == id).cloned())
        };
        let p = refold_goal("d", get, naming_of).unwrap().unwrap();
        assert_eq!(p.goal_id, "d");
        assert_eq!(p.declared_by_key_id, "alice");
        assert_eq!(p.declared_at, at(0));
        assert_eq!(p.body.goal_text, "v2", "the head is the chain's end");
        assert_eq!(p.attestation_id, "s2");
        assert_eq!(p.persist_row_hash, "h-s2");
        assert_eq!(p.retired_at, None);
        // Order-independent: the rows named, reversed.
        let mut rev = vec![s1.clone(), foreign.clone(), bodyless.clone()];
        assert_eq!(chain_next(&d, &rev).unwrap().attestation_id, "s1");
        rev.reverse();
        assert_eq!(chain_next(&d, &rev).unwrap().attestation_id, "s1");
        assert!(chain_next(&d, &[foreign.clone(), bodyless.clone()]).is_none());
        // Two amendments of one link (a replay slot): the latest wins.
        let s1b = row("s1b", "supersedes", "alice", naming("d", body("v1b")), 5);
        assert_eq!(
            chain_next(&d, &[s1.clone(), s1b.clone()])
                .unwrap()
                .attestation_id,
            "s1b"
        );

        // Retractions.
        let w = row("w", "withdraws", "alice", retraction("d", "withdraws"), 7);
        let p = fold_goal(&d, std::slice::from_ref(&w), &s2).unwrap();
        assert_eq!(
            p.retired_at,
            Some(at(7)),
            "retired at the withdraws' instant"
        );
        let r = row("r", "recants", "alice", retraction("d", "recants"), 3);
        assert!(fold_goal(&d, &[w.clone(), r.clone()], &s2).is_none());
        assert!(fold_goal(&d, &[r.clone(), w.clone()], &s2).is_none());
        let mw = row(
            "mw",
            "withdraws",
            "mallory",
            retraction("d", "withdraws"),
            8,
        );
        let mr = row("mr", "recants", "mallory", retraction("d", "recants"), 8);
        let p = fold_goal(&d, &[mw, mr], &d).unwrap();
        assert_eq!(p.retired_at, None, "an unentitled retraction is ignored");
        // A retraction naming a link, not the declaration, retires nothing.
        let wl = row("wl", "withdraws", "alice", retraction("s1", "withdraws"), 8);
        assert_eq!(fold_goal(&d, &[wl], &s2).unwrap().retired_at, None);
        // Not a declaration; a head without a body.
        assert!(fold_goal(&s1, &[], &s1).is_none());
        assert!(fold_goal(&d, &[], &bodyless).is_none());
        let not_goal = row(
            "n",
            "scores",
            "alice",
            serde_json::json!({"dimension": "config:x:v1", "score": 1.0}),
            0,
        );
        assert!(!is_goal_declaration(&not_goal));
        let none = refold_goal(
            "n",
            |_| Ok::<_, ()>(Some(not_goal.clone())),
            |_| Ok(Vec::new()),
        )
        .unwrap();
        assert!(none.is_none());
        assert!(
            refold_goal("gone", |_| Ok::<_, ()>(None), |_| Ok(Vec::new()))
                .unwrap()
                .is_none()
        );
    }

    /// I1177 (unit) — the projection's columns as the backends' writers
    /// read them (`sqlite_project_goal` / `pg_project_goal`): the derived
    /// ones (canonical text, scale, cohort, dimension, deliberation) and the
    /// carried ones; a deliberation reference renders as canonical JSON, and
    /// the goal carries the declaration's id and score.
    #[test]
    fn i1177_the_projection_carries_every_column() {
        let d = row("d", "scores", "alice", body("  two   words "), 0);
        let p = fold_goal(&d, &[], &d).unwrap();
        assert_eq!(p.goal_id, "d");
        assert_eq!(p.declared_by_key_id, "alice");
        assert_eq!(
            super::super::ledger_projection::render_instant(p.declared_at),
            "1970-01-01T00:00:00.000000Z"
        );
        assert_eq!(p.body.goal_text, "  two   words ");
        assert_eq!(p.goal_text_canonical(), "two words");
        assert_eq!(p.body.scope.scale(), "self");
        assert_eq!(p.body.scope.cohort_id(), None);
        assert_eq!(p.body.meta_goal_alignment.dimension.as_str(), "justice");
        assert_eq!(p.body.meta_goal_alignment.rationale, "r");
        assert_eq!(p.meta_deliberation(), None);
        assert_eq!(p.retired_at, None);
        assert_eq!(p.persist_row_hash, "h-d");
        assert_eq!(p.attestation_id, "d");
        assert_eq!(p.body.score, 0.5);
        let mut with_ref = body("t");
        with_ref["meta_goal_alignment"]["deliberation_ref"] =
            serde_json::json!({"artifact_type": "pdma", "artifact_id": "p"});
        let d2 = row("d2", "scores", "alice", with_ref, 0);
        let p2 = fold_goal(&d2, &[], &d2).unwrap();
        assert_eq!(
            p2.meta_deliberation().as_deref(),
            Some(r#"{"artifact_id":"p","artifact_type":"pdma"}"#)
        );
        let g = p2.to_goal();
        assert_eq!(
            (g.goal_id.as_str(), g.attestation_id.as_str()),
            ("d2", "d2")
        );
        assert_eq!(g.score, 0.5);
    }
}
