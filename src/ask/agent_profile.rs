//! v63.8.0 (CC 2.7.11, CC 3.1.5, CC 3.3.6) — **WHICH CONTENT IS AN AGENT'S
//! PROFILE.** The amendments a Wise Authority approved, as the agent's
//! `identity_amendment` chain names each by the SHA-256 of its bytes. They go
//! with the agent to a later owner; nothing else it kept does.
//!
//! Which links count is the Kernel's [`profile`]: the chain from its base, each
//! link approved in the text it applies by whoever holds the seat. A link that
//! is not counted carries nothing. The base's digest is the shipped template's,
//! which comes with the agent.
//!
//! LIMIT. Whether the unscoped seat a response was given under names a licensing
//! authority its holder has no licence from is not read here
//! (`AmendmentRow::unlicensed`).

use super::rows::{self, Asked, Loaded};
use super::seats::{self, AskError};
use crate::federation::edition2::names::RowId;
use crate::federation::FederationDirectory;
use crate::present::{Key, PRow};
use ciris_kernel5::amendment::{profile, AmendmentRow, Kind};
use ciris_kernel5::seat::DeferralSeat;
use ciris_verify_core::cde::Value;
use ciris_verify_core::namespace_match::family_id;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// The SHA-256 of some bytes.
pub(crate) type Digest = [u8; 32];

/// An amendment, or a response one cites, as the Kernel reads it.
struct Link {
    id: RowId,
    kind: Kind,
    /// Whose statement it is.
    signer: Key,
    subject: Key,
    digest: Option<Digest>,
    authorized_by: Option<RowId>,
    prev: Option<RowId>,
    approved: bool,
    head: Option<RowId>,
}

impl AmendmentRow for Link {
    type Id = RowId;
    type Key = Key;
    type Digest = Digest;
    fn id(&self) -> &RowId {
        &self.id
    }
    fn kind(&self) -> Kind {
        self.kind
    }
    fn signer(&self) -> &Key {
        &self.signer
    }
    fn subject(&self) -> Option<&Key> {
        Some(&self.subject)
    }
    fn digest(&self) -> Option<&Digest> {
        self.digest.as_ref()
    }
    fn authorized_by(&self) -> Option<&RowId> {
        self.authorized_by.as_ref()
    }
    fn prev(&self) -> Option<&RowId> {
        self.prev.as_ref()
    }
    fn approved(&self) -> bool {
        self.approved
    }
    fn head(&self) -> Option<&RowId> {
        self.head.as_ref()
    }
}

/// The `amendment_digest` a row states.
fn digest_of(p: &Value) -> Option<Digest> {
    let d = match p.get_text("amendment_digest")? {
        Value::Array(a) => a.get(1).and_then(Value::as_bytes),
        Value::Bytes(b) => Some(b.as_slice()),
        _ => None,
    };
    <[u8; 32]>::try_from(d?).ok()
}

impl Link {
    fn of(row: &PRow, kind: Kind) -> Self {
        let named = |role: &str| row.refs.iter().find(|n| n.role == role).map(|n| n.row);
        let p = row.payload.as_ref();
        let dimension = p
            .and_then(|p| p.get_text("dimension"))
            .and_then(Value::as_text);
        Self {
            id: row.id,
            kind,
            signer: row
                .voices
                .first()
                .map_or_else(|| row.signer.clone(), |v| v.iss.clone()),
            subject: row.sub.clone(),
            digest: p.and_then(digest_of),
            authorized_by: named("also:cites"),
            prev: named("prev"),
            approved: dimension.is_some_and(|d| d.starts_with("deferral:response:approved:")),
            head: named("head"),
        }
    }
}

/// **The digests of the amendments that count in `agent`'s chain**, over the
/// rows held. While it cannot be told whether a link joins the chain or forks
/// it, those before it.
///
/// # Errors
/// [`AskError::Waiting`] where a seat cannot be told yet; read failures.
pub(crate) fn amendments_of<'a, D>(
    dir: &'a D,
    agent: &'a Key,
) -> Asked<'a, Arc<BTreeSet<Digest>>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let read = move || -> Asked<'a, BTreeSet<Digest>, AskError> { Box::pin(read(dir, agent)) };
    Box::pin(rows::answered(dir, format!("profile of {agent}"), read))
}

async fn read<D>(dir: &D, agent: &Key) -> Result<BTreeSet<Digest>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let family = family_id("identity_amendment");
    let mut links = Vec::new();
    let mut seated: BTreeMap<(RowId, Key), Option<DeferralSeat>> = BTreeMap::new();
    let mut responses = BTreeSet::new();
    for id in rows::rows_about_in_family(dir, &family, agent).await? {
        if let Loaded::Row(row) = rows::load_row(dir, &id).await? {
            let link = Link::of(&row, Kind::Amendment);
            responses.extend(link.authorized_by);
            links.push(link);
        }
    }
    let approves = family_id("deferral:response:{outcome}");
    for id in responses {
        let Loaded::Row(row) = rows::load_row(dir, &id).await? else {
            continue;
        };
        let is_one = row.family == approves;
        let link = Link::of(&row, if is_one { Kind::Response } else { Kind::Other });
        if let Some(head) = link.head.filter(|_| is_one) {
            let by = link.signer.clone();
            let seat = seats::deferral_seat_at(dir, &head, agent, &by, None).await?;
            seated.insert((head, by), seat);
        }
        links.push(link);
    }
    let links: Vec<&Link> = links.iter().collect();
    let seat = |head: &RowId, by: &Key, _: Option<&str>| {
        let known = seated.get(&(*head, by.clone())).copied().flatten();
        known.ok_or(*head)
    };
    Ok(profile(&links, agent, &seat).digests.into_iter().collect())
}
