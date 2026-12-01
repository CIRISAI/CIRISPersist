//! v62.0.0 (JSON-cut slice B) — **what an edition-2 serve path may hand a
//! requester**: the JSON-era serve rule, applied to statements.
//!
//! The statement store (`ceg_statements`) holds every statement this node
//! admitted, as received. Reading it directly would serve what the JSON
//! listing withheld. Every edition-2 serve path therefore asks
//! [`servable_to`] of each statement, which applies the SAME rule the JSON
//! listing (`list_attestations_since`, `read_plan::serve_rule_parts`) applies
//! to the row the statement maps to, and adds the requester's audience:
//!
//! - **tier**: a `local`-tier row never reaches the serve surface (E5);
//! - **row type**: under enforcement an unregistered type is not served
//!   (CC 2.4, #975), and a retired carrier never is;
//! - **purge plane**: a row an `attestation` purge tombstone names is not
//!   served. (Stricter than the JSON read: the tombstone's
//!   accountability-record and person-subject voids are not granted here; a
//!   withheld void is a row a peer re-fetches from a node that grants it.)
//! - **the delivered key** (v62.0.0, wave T1; CC 2.1): the audience is the
//!   members at the head plus the key the family delivers the row to (a
//!   membership proposal's invitee, a key grant's recipient, the owner's own
//!   node on an owner-binding), so an invitee is served its invitation. No
//!   blanket rule serves a row to every key it names;
//! - **audience** ("never serve what the requester is not party to"): a
//!   commons row (`federation` / `species` / `biosphere`) is served to
//!   anyone; a `self` / `family` / room (`community`, `affiliations`) row
//!   only to a requester party to it, asked of THIS node's rosters
//!   ([`replication::hold::is_audience`], the receiver-side test, with the
//!   requester as the party). An anonymous read (no requester) serves the
//!   commons only.
//!
//! Key-plane statements (`key:record`, `key:revocation`) and signed objects
//! (genesis bundle voices) are public and always served. A voice of a row
//! follows its row. v62.0.0 (wave T1) — a statement that maps to NO
//! attestation row (a group voice, which lands in its typed table; a counted
//! row still gathering voices; another statement-only family) is judged from
//! the statement itself ([`super::group_serve::servable_without_row`]): a
//! group voice by the group's members at the head it names, the member it
//! names and the founders; any other by the scope its payload states, an
//! absent scope reading as `federation` (the attestation default). The purge plane applies to it
//! as to a row.
//!
//! The serve paths: [`statements_served_to`] (the listing, behind
//! `Engine::edition2_statements_served_to`), [`super::store::lookup_by_id`]
//! (the point read, anonymous) and the statement-id wire index
//! (`list_wire_hashes_since("Statement")`, anonymous).
//!
//! [`replication::hold::is_audience`]: crate::federation::replication::hold::is_audience

use ciris_verify_core::cde::Value;

use super::liveness::{statement_parts, KEY_REVOCATION_FAMILY};
use super::store::{ServedStatement, StatementCursor};
use crate::federation::types::cohort_scope as cs;
use crate::federation::{Error, FederationDirectory};

/// One page of a filtered serve listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServedPage {
    /// The statements this requester is served, as received.
    pub statements: Vec<ServedStatement>,
    /// Where the next page resumes: the last statement SCANNED (served or
    /// withheld), so a page of withheld statements still advances. `None`
    /// when the store had nothing after the cursor.
    pub next: Option<StatementCursor>,
    /// v62.0.0 (RL-fix1; CC 5.3.4) — how many scanned statements were
    /// withheld because they WAIT for this node to reach a root
    /// ([`SERVE_WAITS_FOR_ROOTED`]): federation-tier rows a rootless node
    /// does not serve to a third party. A count a host can read and render;
    /// zero on a node whose own standing chain reaches a root.
    pub waiting_for_rooted: u32,
}

/// v62.0.0 (RL-fix1; CC 5.3.4 "What crosses before Rooted") — the reason a
/// serve path withholds a federation-tier (commons) row on a node whose own
/// standing chain reaches no root: "What waits for `Rooted` (CC 3.2 T8) is
/// what the node serves to a third party: a federation-tier row, and any
/// self-authored row about someone other than the peer." A wait, never a
/// refusal: the row is held as it was, and is served once a root is reached.
pub const SERVE_WAITS_FOR_ROOTED: &str = "serve_waits_for_rooted";

/// Per serve call: this node's rooting, read once, and the waits counted.
#[derive(Default)]
struct ServeCtx {
    rooted: std::sync::OnceLock<bool>,
    waiting: std::sync::atomic::AtomicU32,
}

tokio::task_local! {
    /// v62.0.0 (RL-fix1) — set while [`statements_served_to`] scans a page.
    static SERVE_CTX: std::sync::Arc<ServeCtx>;
}

/// v62.0.0 (RL-fix1; CC 5.3.4, CC 5.4 "Who carries what") — **the
/// bootstrap kinds and the allegiance facts**, by the statement's own
/// family: what crosses to any peer before either side is Rooted. CC part_5
/// l.1129: "the public self-authenticating rows, which are key records and
/// revocations, occurrences, a sender's own allegiance rows and the routes
/// of unowned nodes"; "the accord's rows and tombstones" (the halt, the
/// notify, the drill, the lifecycle). So:
///
/// - `key:record`, `key:revocation` (served before this is asked);
/// - `identity:occurrence` (an occurrence and its bind, which carries the
///   route and the transit key: CC 5.3.4 l.730, "that identity's own
///   hybrid-signed `transport_destination` row … from any source"),
///   `identity:occurrence_revocation` and `revocation:{entity_type}:{reason}`;
/// - `transport:canonical_rebind` (a seat's route);
/// - an agent's owner binding (`ownership:{relation}:{target_kind}:{version}`);
///   a person's owner binding (a `self:delegates_to` owner-binding row) is
///   recognised by its row ([`commons_servable`]'s `allegiance`);
/// - the accord's invocation and lifecycle rows (`edition2::halt`).
///
/// Signed objects (genesis bundle voices) are public and served before this
/// is asked. The pairing plane's sealed asks (an invitation, a key grant, a
/// device join) are rows ADDRESSED to the requester, served by
/// `group_serve::delivered_to_requester`.
#[must_use]
pub fn is_bootstrap_kind(statement: &[u8]) -> bool {
    use ciris_verify_core::namespace_match::family_id;
    if super::halt::is_invocation(statement) || super::halt::is_lifecycle(statement) {
        return true;
    }
    let Some((protected, _)) = statement_parts(statement) else {
        return false;
    };
    let Some(family) = protected.get_int(-70002).and_then(Value::as_text) else {
        return false;
    };
    let is = |f: &str| family == f || family == family_id(f);
    is(ciris_verify_core::edition2::keys::KEY_RECORD_FAMILY)
        || is(KEY_REVOCATION_FAMILY)
        || is(super::occurrence::OCCURRENCE_FAMILY)
        || is(super::occurrence::OCCURRENCE_REVOCATION_FAMILY)
        || is(super::typed::OCCURRENCE_REVOCATION_PREFIX)
        || is(super::typed::REVOCATION_PREFIX)
        || is(super::transport_rebind::REBIND_FAMILY)
        || is("ownership:{relation}:{target_kind}:{version}")
}

tokio::task_local! {
    /// v62.0.0 (RL-fix2b) — set while persist reads its OWN store through a
    /// listing that is also a serve surface (a sweep, the key plane's own
    /// walk, the replication apply's held check): no peer is served, so no
    /// row waits.
    static INTERNAL_READ: ();
}

/// v62.0.0 (RL-fix2b) — run `fut` as one of persist's own reads of its
/// store ([`rooted_for_serve`] then reads `true`): the serve wait applies to
/// what a node hands a peer, never to what it reads for itself.
pub(crate) async fn as_internal_read<T>(fut: impl std::future::Future<Output = T>) -> T {
    INTERNAL_READ.scope((), fut).await
}

/// v62.0.0 (RL-fix2c) — **what this store will serve a third party**: the
/// read a host calls at startup instead of inferring it from side effects.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ServeStanding {
    /// The store's node key (`FederationDirectory::node_key_id`). `None`
    /// when no constructor could derive one (a classical-only signer, a P-256
    /// keystore fallback, a hardware public-key read that failed at boot).
    pub node_key_id: Option<String>,
    /// Does this node's own standing chain reach a root
    /// ([`node_is_rooted`]; always `false` with no node key)?
    pub rooted: bool,
    /// `!rooted`: federation-tier rows are WITHHELD from third parties
    /// ([`SERVE_WAITS_FOR_ROOTED`]). A host warns loudly when this is true
    /// AND `node_key_id` is `None` (a misconfiguration, not a pre-genesis
    /// state).
    pub withholds_federation_tier: bool,
}

/// v62.0.0 (RL-fix2b) — the dimension prefixes of the attestation-plane
/// bootstrap kinds (CC part_5 l.1129: occurrences, revocations, a sender's
/// own allegiance rows): ONE list, read by the Rust row test
/// ([`row_waits_unrooted`]) and by the SQL serve rule
/// (`read_plan::served_while_unrooted_sql`).
pub(crate) const BOOTSTRAP_DIMENSION_PREFIXES: [&str; 3] =
    ["identity:occurrence", "revocation:", "ownership:"];

/// v62.0.0 (RL-fix2b) — **does an attestation row WAIT on a node that is not
/// rooted?** A commons-scope row that is neither an owner binding
/// (`admission::is_owner_binding_envelope`) nor a bootstrap kind by its
/// dimension ([`BOOTSTRAP_DIMENSION_PREFIXES`]). The SQL form is
/// `read_plan::served_while_unrooted_sql`; the two are the same decision.
#[must_use]
pub(crate) fn row_waits_unrooted(a: &crate::federation::Attestation) -> bool {
    let commons =
        cs::Scope::parse(&a.cohort_scope).map(cs::Scope::placement) == Some(cs::Placement::Commons);
    if !commons || crate::federation::admission::is_owner_binding_envelope(&a.attestation_envelope)
    {
        return false;
    }
    let dim =
        crate::federation::admission::envelope_dimension(&a.attestation_envelope).unwrap_or("");
    !BOOTSTRAP_DIMENSION_PREFIXES
        .iter()
        .any(|p| dim.starts_with(p))
}

/// Is `attestation_type` served under the row-type rule in force?
fn row_type_served(attestation_type: &str) -> bool {
    use crate::federation::row_type::{
        enforcement, is_registered, retired_carrier, RowTypeEnforcement,
    };
    retired_carrier(attestation_type).is_none()
        && (enforcement() != RowTypeEnforcement::Enforce || is_registered(attestation_type))
}

/// v62.0.0 (RL-fix23) — **is this bootstrap bind CONCLUDED?** An
/// `identity:occurrence` bind is concluded when the occurrence it states
/// (`identity_key_id`, `occurrence_key_id`, at its own `asserted_at`) is held
/// in the occurrence read model, which the bind's door writes only when every
/// voice is counted. Every other family: `false` (a second-signer row with no
/// typed row is never inferred concluded from the absence of a hold).
///
/// VD-step1 — the conclusion is the one verdict's
/// ([`super::verdict::row_state`]); this keeps RL-fix23's family scope.
///
/// # Errors
/// Directory reads.
pub(crate) async fn bootstrap_bind_concluded<F>(dir: &F, statement: &[u8]) -> Result<bool, Error>
where
    F: FederationDirectory + ?Sized,
{
    use ciris_verify_core::namespace_match::family_id;
    let Some((protected, _)) = statement_parts(statement) else {
        return Ok(false);
    };
    let family = protected.get_int(-70002).and_then(Value::as_text);
    let occ_family = super::occurrence::OCCURRENCE_FAMILY;
    if family != Some(occ_family) && family != Some(family_id(occ_family).as_str()) {
        return Ok(false);
    }
    let Some(rid) = super::names::RowId::of_statement(statement) else {
        return Ok(false);
    };
    Ok(super::verdict::row_state(dir, &rid).await?.is_concluded())
}
