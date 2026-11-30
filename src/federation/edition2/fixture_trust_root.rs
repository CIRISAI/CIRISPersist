//! v62.0.0 — **a node ROOTED under the genesis bundle**, stood up through the
//! doors a node uses (CC 3.2 T3–T6).
//!
//! THE ROOT IS THE BUNDLE'S LINEAGE (CC 3.2 T5, "The root is the bundle's
//! lineage"): it is named by the bundle's `family_key_id`, its charter is the
//! bundle's `charter` member, its conferring roster is the bundle's
//! `holders`. "There is no other kind of root. A key that signs a charter
//! about itself is no root." So this fixture founds no root community and
//! signs no charter row (LEAD-root1; the earlier W1b form did both, under a
//! key whose id was also the community's):
//!
//! 1. the genesis bundle in force (`fixture_genesis::install_v2` when none is
//!    held);
//! 2. THIS node's `trust:accepts:v1` edge to the lineage, attached on the
//!    bundle in force (`attached_head_digest`, CC 3.2 T4a);
//! 3. on request ([`put_conferral`]), a grant from the root: a
//!    `trust:confers:v1` row COUNTED over the holders of the bundle in force,
//!    naming that bundle in `refs.head`, and the grantee's acceptance.
//!
//! Every statement goes through the statement door. **Idempotent per
//! directory**: every instant derives from the bundle in force.

use ciris_crypto::composite::CompositeSigningKey;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::{row_ref, sign_row_statement, Digest32};
use ciris_verify_core::namespace_match;

use super::fixture_genesis;
use super::fixture_switch as e2;
use super::genesis::genesis_in_force;
use super::group_fixtures::row_id_of;
use super::names::RowId;
use crate::federation::{Error, FederationDirectory};

/// What [`rooted_trust_root`] stood up.
#[derive(Clone, Debug)]
pub struct RootedTrustRoot {
    /// The root: the LINEAGE of the bundle in force, by its `family_key_id`
    /// (a name, never a key or a group).
    pub lineage: String,
    /// The object id of the bundle in force the node attached on.
    pub head: Digest32,
    /// The identity-refs of the holders asked for, in the order given.
    pub founders: Vec<String>,
    /// Their holder seeds, same order ([`Self::founder_key`]).
    pub founder_seeds: Vec<u8>,
    /// The protocol asked for (kept for callers that state it).
    pub protocol: String,
    /// THIS node's `trust:accepts:v1` edge to the lineage.
    pub acceptance: RowId,
}

impl RootedTrustRoot {
    /// Holder `i`'s signing key (its bundle-placed holder key).
    #[must_use]
    pub fn founder_key(&self, i: usize) -> CompositeSigningKey {
        fixture_genesis::test_key(self.founder_seeds[i])
    }
}

fn text(s: &str) -> Value {
    Value::Text(s.to_owned())
}

/// A payload map in deterministic key order.
fn map(members: Vec<(&str, Value)>) -> Value {
    let mut m: Vec<(Value, Value)> = members.into_iter().map(|(k, v)| (text(k), v)).collect();
    m.sort_by_key(|(k, _)| cde::encode(k));
    Value::Map(m)
}

fn refused(step: &str, detail: impl std::fmt::Display) -> Error {
    Error::InvalidArgument(format!("fixture_trust_root: {step}: {detail}"))
}

/// A `delegates_to` statement at a `trust:{job}:{version}` dimension.
fn trust_edge(
    key: &CompositeSigningKey,
    iss: &str,
    sub: &str,
    members: Vec<(&str, Value)>,
) -> Result<Vec<u8>, Error> {
    sign_row_statement(
        key,
        iss,
        sub,
        crate::federation::types::attestation_type::DELEGATES_TO,
        &namespace_match::family_id("trust:{job}:{version}"),
        &map(members),
        vec![],
    )
    .map_err(|e| refused("sign a trust edge", e))
}

/// W1-fix2 — **a fixture row must CONCLUDE** (its typed row is held in
/// `federation_attestations`). A row the fold holds is an `Err` naming the
/// fold's reason and the refusal its gate would have raised, so a red says
/// WHY instead of failing later at a standing read.
async fn require_concluded<D>(dir: &D, step: &str, row_id: &RowId) -> Result<(), Error>
where
    D: FederationDirectory + ?Sized,
{
    if dir.get_attestation(&row_id.hex()).await?.is_some() {
        return Ok(());
    }
    Err(refused(
        step,
        match super::fold::why_held(dir, row_id).await? {
            Some(h) => format!(
                "row {} concludes nothing: held `{}` ({})",
                row_id.hex(),
                h.reason,
                h.detail
            ),
            None => format!("row {} is neither concluded nor held", row_id.hex()),
        },
    ))
}

/// The instant [`put_conferral`] states a grant at: the bundle in force's
/// newest tip + 90 s (after the root's own rows; idempotent per directory).
async fn conferral_instant<D>(dir: &D) -> Result<u64, Error>
where
    D: FederationDirectory + ?Sized,
{
    Ok(genesis_in_force(dir)
        .await?
        .tips()
        .iter()
        .map(|t| t.asserted_at)
        .max()
        .ok_or_else(|| refused("conferral", "no bundle in force"))?
        + 90_000)
}
