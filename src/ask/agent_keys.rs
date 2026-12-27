//! v63.8.0 (CC 3.3.6, CC 2.6.1.7, CC 3.3.6.4) — **THE FURTHER KEYS OF AN
//! AGENT.** An agent that runs in several places has one key in each. Its
//! first key is its identity. Every further key is added under it by an
//! `identity:occurrence` row and then signs as the agent: `kid` its own, `iss`
//! the agent. So the agent's rows at `self` are one set wherever they were
//! signed, as a person's are across their devices.
//!
//! WHO ADDS ONE: the agent's OWNER, a person (CC 3.3.6: "an agent's occurrence
//! binds the agent's own identity, and its owner authors it"), by an owner
//! binding of the agent that the row names in `refs.also.cites` and that is
//! held: a row that names none adds nothing, whatever else is held. The added
//! key states the row too. An agent adds no key to itself, and no occurrence it
//! authored proves one.
//!
//! TWO QUESTIONS, as for a person's devices (CC 2.6.1.7: "an eviction ends
//! authority and not authorship"):
//!
//! - WHOSE STATEMENT ([`key_of_agent`]): is the key the agent's at the statement's
//!   instant? Read from raw statements, by the statement proof
//!   ([`super::admit::voice_reading`]); it asks no seat reading and no row
//!   loader. Holding more rows about the key never takes a yes away.
//! - WHETHER IT COUNTS ([`speaks`]): has the owner the agent has NOW added the
//!   key, and does every end of it reach the row? Asked by
//!   [`super::authority::speaks_for`]. An end is the owner's eviction of the
//!   key or the key's own (a revocation, a rotation). An eviction reaches a
//!   row that is in its past (`refs.trusted_through` included), and a row
//!   that has a later adding in its own past, where that adding has the
//!   eviction in its past (CC 2.6.1.7).
//!
//! WHAT FOLLOWS. When the agent changes owner, none of its further keys counts,
//! and the new owner adds new ones: [`add`] refuses a key another owner added,
//! which would bring back what it signed in between. When its first key is revoked it has no
//! owner, and no further key counts. A key two agents have added signs as
//! neither.
//!
//! WHO READS ITS CONTENT ([`content_keys_of_agent`]): content of the agent's own
//! is wrapped to each live key of it whose content-KEM keys its owner has
//! stated, the first key's by a row of its own (identity and occurrence both
//! the agent), which adds nothing.
//!
//! NEEDS FROM KERNEL, NEEDS FROM VERIFY. The Kernel reads an agent's key as
//! itself and has no list of an agent's keys; Verify's `key_of_at` takes an
//! occurrence only where its identity authored it. Until they state the rule
//! it is composed here, from Verify's answer for each statement and the
//! Kernel's for the owner, the owner's keys and an end of a key.

use super::audience::{self, AudienceError, OwnerRead, OWNERSHIP_PREFIX};
use super::authority::{self, Speaks};
use super::occurrence_plan::{scope_stated, OwedScope, PlanError};
use super::produce::{
    self, BindingScope, Eviction, GrantPlacement, Occurrence, OccurrenceKind, Pen,
};
use super::rows::{self, Asked, Loaded};
use super::seats::{self, AskError};
use super::{party, voice_gate, withdrawals};
use crate::federation::edition2::door::AdmittedRow;
use crate::federation::edition2::emit::Draft;
use crate::federation::edition2::index_reads::RowSelector;
use crate::federation::edition2::names::RowId;
use crate::federation::edition2::occurrence::{current_roster_head, OCCURRENCE_FAMILY};
use crate::federation::edition2::produce::TRUSTED_THROUGH_MAX;
use crate::federation::edition2::typed::OCCURRENCE_REVOCATION_PREFIX;
use crate::federation::malformed_row::{
    AGENT_OCCURRENCE_NOT_OWNER_AUTHORED, AGENT_OCCURRENCE_UNOWNED,
};
use crate::federation::types::attestation_type;
use crate::federation::types::identity_type::{ACCORD_HOLDER, AGENT, USER};
use crate::federation::{Error, FederationDirectory};
use crate::present::{Key, PRow};
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::keys::{check_key_record, KEY_RECORD_FAMILY};
use ciris_verify_core::edition2::{
    check_identity_occurrence, identity_ref, identity_ref_thumbprint, Digest32, KeyDirectory,
    KeyLookup, KeyOf,
};
use ciris_verify_core::namespace_match::family_id;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// The `device_class` of an agent's key (CC 3.3.6).
pub(crate) const DEVICE_CLASS: &str = "agent";

/// The dimensions of a binding that makes a person an agent's owner, up to
/// the kind of the key it binds (`node` or `agent`).
const OWNS: &str = "ownership:responsible_party:";

// ------------------------------------------------------ whose statement it is

/// What a key says it is, by the records it signed for itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// `user` or `accord_holder`, whatever else it states: read first, as the
    /// key lane reads it.
    Person,
    /// `agent`.
    Agent,
    /// Neither.
    Other,
    /// No record of it is held, or none is proven yet.
    NotHeld,
}

/// The records `key` signed for itself, with the types each states. No
/// signature is checked.
async fn own_records<D>(dir: &D, key: &str) -> Result<Vec<(AdmittedRow, Vec<String>)>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = Vec::new();
    for st in dir
        .edition2_statements_about(KEY_RECORD_FAMILY, key)
        .await?
    {
        let Ok(v) = rows::decode_statement(&st) else {
            continue;
        };
        if v.iss != key || identity_ref(&v.kid) != key {
            continue;
        }
        if let Ok(rec) = check_key_record(&v.payload) {
            if rec.kid == v.kid {
                out.push((v, rec.identity_type));
            }
        }
    }
    Ok(out)
}

/// Whether a record `key` signed for itself covers `at_ms`. Where none does,
/// the door holds what the key signs then and it counts for nothing (CC
/// 2.4.1.1).
pub(super) async fn has_record_at<D>(dir: &D, key: &str, at_ms: u64) -> Result<bool, Error>
where
    D: FederationDirectory + ?Sized,
{
    let read = || -> Asked<'_, Vec<(u64, Option<u64>)>, Error> {
        Box::pin(async {
            let records = own_records(dir, key).await?;
            let read = records.iter().map(|(v, _)| check_key_record(&v.payload));
            Ok(read
                .flatten()
                .map(|r| (r.asserted_at, r.valid_until))
                .collect())
        })
    };
    let covers = |(from, until): &(u64, Option<u64>)| {
        *from <= at_ms && until.is_none_or(|until| at_ms < until)
    };
    let spans = rows::answered(dir, format!("record spans of {key}"), read).await?;
    Ok(spans.iter().any(covers))
}

fn kind_of<'a, D>(dir: &'a D, key: &'a str) -> Asked<'a, Kind, Error>
where
    D: FederationDirectory + ?Sized,
{
    Box::pin(async move {
        let kept = rows::proof_state(dir).await;
        let mut kind = Kind::NotHeld;
        for (v, types) in own_records(dir, key).await? {
            if !voice_gate::is_proven(dir, kept.as_deref(), &v).await? {
                continue;
            }
            let says = |what: &str| types.iter().any(|t| t == what);
            if says(USER) || says(ACCORD_HOLDER) {
                return Ok(Kind::Person);
            }
            if says(AGENT) {
                kind = Kind::Agent;
            } else if kind == Kind::NotHeld {
                kind = Kind::Other;
            }
        }
        Ok(kind)
    })
}

/// Whether `key` is an agent's own identity. No signature is checked for a key
/// whose records do not say `agent`, a person's among them.
///
/// # Errors
/// Directory read failures.
pub(super) async fn is_agent<D>(dir: &D, key: &str) -> Result<bool, Error>
where
    D: FederationDirectory + ?Sized,
{
    let read = || -> Asked<'_, bool, Error> {
        Box::pin(async {
            let says_so = own_records(dir, key)
                .await?
                .iter()
                .any(|(_, types)| types.iter().any(|t| t == AGENT));
            Ok(says_so && kind_of(dir, key).await? == Kind::Agent)
        })
    };
    Ok(*rows::answered(dir, format!("is an agent {key}"), read).await?)
}

/// A held `identity:occurrence` row that states the adding of a further key to
/// an agent by somebody else.
#[derive(Clone, Debug)]
struct Adding {
    row: RowId,
    agent: Key,
    key: Key,
    /// Its author: the agent's owner, where it holds ([`Adding::holds`]).
    by: Key,
    from_ms: u64,
    until_ms: Option<u64>,
    /// Where it is placed.
    at: Option<OwedScope>,
    /// The rows it names under `refs.also.cites`.
    cites: Vec<RowId>,
    voices: Vec<AdmittedRow>,
}

/// What the held statements say of one [`Adding`].
#[derive(Clone, Debug, PartialEq, Eq)]
enum Proof {
    Yes,
    No,
    /// Not told yet: the keys and rows it waits on, labelled as
    /// [`super::admit::VoiceReading::Waiting`] labels them.
    Waits(Vec<String>),
}

fn text(p: &Value, member: &str) -> Option<String> {
    p.get_text(member)
        .and_then(Value::as_text)
        .map(str::to_owned)
}

/// Whether one of `voices` that `said` picks is a proven statement.
async fn stated<D>(
    dir: &D,
    kept: Option<&rows::Kept>,
    voices: &[AdmittedRow],
    said: impl Fn(&AdmittedRow) -> bool,
) -> Result<bool, Error>
where
    D: FederationDirectory + ?Sized,
{
    for v in voices {
        if said(v) && voice_gate::is_proven(dir, kept, v).await? {
            return Ok(true);
        }
    }
    Ok(false)
}

impl Adding {
    /// The row of `voices` read as an adding; `None` where it states anything
    /// else (a person's device, a key's binding to itself, another class).
    fn of(voices: Vec<AdmittedRow>) -> Option<Self> {
        let first = voices.first()?;
        let p = &first.payload;
        let (agent, key) = (text(p, "identity_key_id")?, text(p, "occurrence_key_id")?);
        let by = first.author.clone()?;
        let adds = first.row_type == attestation_type::SCORES
            && first.sub == key
            && text(p, "device_class").as_deref() == Some(DEVICE_CLASS)
            && agent != key
            && by != agent
            && by != key
            && check_identity_occurrence(p).is_ok();
        if !adds {
            return None;
        }
        Some(Self {
            row: first.row_id,
            from_ms: first.asserted_at_ms,
            until_ms: p.get_text("valid_until").and_then(Value::as_u64),
            at: scope_stated(p),
            cites: first
                .names
                .iter()
                .filter(|n| n.role == "also:cites")
                .map(|n| n.row)
                .collect(),
            agent,
            key,
            by,
            voices,
        })
    }

    /// Whether its span `[asserted_at, valid_until)` covers `at_ms`.
    fn covers(&self, at_ms: u64) -> bool {
        self.from_ms <= at_ms && self.until_ms.is_none_or(|u| at_ms < u)
    }

    /// **Whether the row adds the key**: the identity is an agent's, the key
    /// an agent's and the author a person; the key and the author have each
    /// stated the row; and the row names, under `refs.also.cites`, an owner
    /// binding of the agent by that person, which is held, stated by the person
    /// and by the agent's own key (CC 2.6.1.7). Whether the binding is still in
    /// force is for [`speaks`].
    async fn holds<D>(&self, dir: &D) -> Result<Proof, Error>
    where
        D: FederationDirectory + ?Sized,
    {
        // The kinds first: the author is a person before any statement of
        // theirs is proven, and a person's statement asks nothing here, so the
        // proof is one step deep.
        for (key, kind) in [
            (&self.agent, Kind::Agent),
            (&self.key, Kind::Agent),
            (&self.by, Kind::Person),
        ] {
            match kind_of(dir, key).await? {
                k if k == kind => {}
                Kind::NotHeld => return Ok(Proof::Waits(vec![key.clone()])),
                _ => return Ok(Proof::No),
            }
        }
        let kept = rows::proof_state(dir).await;
        let kept = kept.as_deref();
        let by_itself = |v: &AdmittedRow, key: &Key| v.iss == *key && identity_ref(&v.kid) == *key;
        let mut waits = Vec::new();
        if !stated(dir, kept, &self.voices, |v| by_itself(v, &self.key)).await? {
            waits.push(format!("row:{}:{}", self.row.hex(), self.key));
        }
        if !stated(dir, kept, &self.voices, |v| v.iss == self.by).await? {
            waits.push(format!("row:{}:{}", self.row.hex(), self.by));
        }
        // The binding is one the row itself names (CC 2.6.1.7): another that is
        // held does not stand in for it.
        let mut bound = false;
        let mut lacks = Vec::new();
        for cited in &self.cites {
            let mut voices = Vec::new();
            for st in dir.edition2_voices(cited).await? {
                voices.extend(rows::decode_statement(&st).ok());
            }
            let Some(first) = voices.first() else {
                lacks.push(format!("row:{}", cited.hex()));
                continue;
            };
            if !self.is_bound_by(first) {
                continue;
            }
            let by_owner = stated(dir, kept, &voices, |v| v.iss == self.by).await?;
            let by_agent = stated(dir, kept, &voices, |v| by_itself(v, &self.agent)).await?;
            if by_owner && by_agent {
                bound = true;
                break;
            }
            for (there, who) in [(by_owner, &self.by), (by_agent, &self.agent)] {
                if !there {
                    lacks.push(format!("row:{}:{who}", cited.hex()));
                }
            }
        }
        if !bound {
            if lacks.is_empty() {
                // Every row it names is held, and none is the binding.
                return Ok(Proof::No);
            }
            waits.append(&mut lacks);
        }
        Ok(if waits.is_empty() {
            Proof::Yes
        } else {
            Proof::Waits(waits)
        })
    }

    /// Whether `v` states that the author owns the agent, outside any room.
    fn is_bound_by(&self, v: &AdmittedRow) -> bool {
        v.family == family_id(OWNERSHIP_PREFIX)
            && v.row_type == attestation_type::DELEGATES_TO
            && v.author.as_ref() == Some(&self.by)
            && v.sub == self.agent
            && text(&v.payload, "dimension").is_some_and(|d| d.starts_with(OWNS))
            && v.payload.get_text("community_id").is_none()
            && v.payload.get_text("family_id").is_none()
    }
}

/// The held statements of `family` about `sub`, those of one row together.
async fn voices_about<D>(dir: &D, family: &str, sub: &str) -> Result<Vec<Vec<AdmittedRow>>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut by_row: BTreeMap<RowId, Vec<AdmittedRow>> = BTreeMap::new();
    for st in dir.edition2_statements_about(family, sub).await? {
        if let Ok(v) = rows::decode_statement(&st) {
            by_row.entry(v.row_id).or_default().push(v);
        }
    }
    Ok(by_row.into_values().collect())
}

/// The held rows that state the adding of `key` to an agent, not proven.
async fn stated_of<D>(dir: &D, key: &str) -> Result<Arc<Vec<Adding>>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let read = || -> Asked<'_, Vec<Adding>, Error> {
        Box::pin(async {
            let rows = voices_about(dir, OCCURRENCE_FAMILY, key).await?;
            Ok(rows.into_iter().filter_map(Adding::of).collect())
        })
    };
    rows::answered(dir, format!("addings of {key}"), read).await
}

/// Those that state the adding of `key` to `agent`, each with its proof. Never
/// asked for an agent nobody names: a proof asks here for the key its
/// statement is signed by, and rows that name each other's keys would go round.
async fn addings_to<D>(dir: &D, key: &str, agent: &str) -> Result<Arc<Vec<(Adding, Proof)>>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let read = || -> Asked<'_, Vec<(Adding, Proof)>, Error> {
        Box::pin(async {
            let mut out = Vec::new();
            for a in stated_of(dir, key).await?.iter() {
                if a.agent == agent {
                    out.push((a.clone(), a.holds(dir).await?));
                }
            }
            Ok(out)
        })
    };
    rows::answered(dir, format!("addings of {key} to {agent}"), read).await
}

/// Whether a key is a further key of an agent at an instant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum KeyOfAgent {
    /// Its owner added it, and the adding covers the instant.
    Yes,
    /// Nothing held says so.
    No,
    /// A held row says so and is not proven yet; what it waits on.
    Waits(Vec<String>),
}

/// **Is `kid` a further key of the agent `iss` at `at_ms`?** For the statement
/// proof, from raw statements only. One indexed read answers no for a key
/// nobody added to an agent.
///
/// # Errors
/// Directory read failures.
pub(super) fn key_of_agent<'a, D>(
    dir: &'a D,
    kid: &'a Digest32,
    iss: &'a str,
    at_ms: u64,
) -> Asked<'a, KeyOfAgent, Error>
where
    D: FederationDirectory + ?Sized,
{
    Box::pin(async move {
        let mut waits = Vec::new();
        for (a, proof) in addings_to(dir, &identity_ref(kid), iss).await?.iter() {
            match proof {
                _ if !a.covers(at_ms) => {}
                Proof::Yes => return Ok(KeyOfAgent::Yes),
                Proof::No => {}
                Proof::Waits(l) => waits.extend(l.iter().cloned()),
            }
        }
        Ok(if waits.is_empty() {
            KeyOfAgent::No
        } else {
            KeyOfAgent::Waits(waits)
        })
    })
}

/// Verify's key directory with one answer more: `kid` is a key of `iss`
/// ([`KeyOfAgent::Yes`]). Everything else is the directory's own answer.
pub(super) struct WithFurtherKey<'a, K> {
    pub(super) keys: &'a K,
    pub(super) kid: Digest32,
    pub(super) iss: Digest32,
}

impl<K: KeyDirectory> KeyDirectory for WithFurtherKey<'_, K> {
    fn lookup(&self, kid: &Digest32, asserted_at: u64) -> KeyLookup {
        self.keys.lookup(kid, asserted_at)
    }

    fn key_of(&self, kid: &Digest32, iss: &Digest32) -> KeyOf {
        if (*kid, *iss) == (self.kid, self.iss) {
            return KeyOf::Yes;
        }
        self.keys.key_of(kid, iss)
    }

    fn key_of_at(&self, kid: &Digest32, iss: &Digest32, at: u64) -> KeyOf {
        if (*kid, *iss) == (self.kid, self.iss) {
            return KeyOf::Yes;
        }
        self.keys.key_of_at(kid, iss, at)
    }

    fn placed_by_genesis(&self, row_id: &Digest32) -> bool {
        self.keys.placed_by_genesis(row_id)
    }

    fn identity_types_at(&self, kid: &Digest32, at: u64) -> Option<Vec<String>> {
        self.keys.identity_types_at(kid, at)
    }

    fn recovery_key_holders(&self, kid: &Digest32) -> Vec<Digest32> {
        self.keys.recovery_key_holders(kid)
    }
}

/// **The agent whose own collective a row is in** (CC 5.2: a row at `self`
/// goes to the nodes of one owner): the agent `row` is signed as, by a further
/// key; for a row under the key's own name, the one agent the key was added
/// to, whether or not it has been ended since (an eviction ends authority, and
/// does not strand what the key had stored). `None` for every other signer.
///
/// # Errors
/// Directory read failures.
pub(super) async fn agent_behind<D>(dir: &D, row: &PRow) -> Result<Option<Key>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let Some(v) = row.voices.first() else {
        return Ok(None);
    };
    if v.iss != v.key {
        let Some(kid) = identity_ref_thumbprint(&v.key) else {
            return Ok(None);
        };
        let at_ms = u64::try_from(row.asserted_at_ms).unwrap_or(0);
        let of = key_of_agent(dir, &kid, &v.iss, at_ms).await?;
        return Ok((of == KeyOfAgent::Yes).then(|| v.iss.clone()));
    }
    let mut of = None;
    for agent in agents_named(dir, &v.key).await? {
        let addings = addings_to(dir, &v.key, &agent).await?;
        if addings.iter().any(|(_, proof)| *proof == Proof::Yes) && of.replace(agent).is_some() {
            return Ok(None);
        }
    }
    Ok(of)
}

/// The agents held rows add `key` to.
async fn agents_named<D>(dir: &D, key: &str) -> Result<BTreeSet<Key>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let stated = stated_of(dir, key).await?;
    Ok(stated.iter().map(|a| a.agent.clone()).collect())
}

/// The further keys whose statements a landed statement can prove, beside the
/// key it states ([`super::admit::keys_proved_by`]): an agent's record or its
/// owner's binding settles every key added to that agent.
///
/// # Errors
/// Directory read failures.
pub(crate) async fn keys_settled_by<D>(dir: &D, statement: &[u8]) -> Result<Vec<Digest32>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let Ok(v) = rows::decode_statement(statement) else {
        return Ok(Vec::new());
    };
    if v.family != KEY_RECORD_FAMILY && v.family != family_id(OWNERSHIP_PREFIX) {
        return Ok(Vec::new());
    }
    Ok(added_to(dir, &v.sub)
        .await
        .map_err(backend)?
        .iter()
        .filter_map(|k| identity_ref_thumbprint(k))
        .collect())
}

/// Whether `row` adds a key to an agent or takes one off, in the word of
/// somebody else than the agent: a row about no person's device list, though
/// the seat lane presents it as a change of one.
pub(super) fn is_about_an_agent(row: &PRow) -> bool {
    let families = [OCCURRENCE_FAMILY, OCCURRENCE_REVOCATION_PREFIX].map(family_id);
    let about = row
        .payload
        .as_ref()
        .and_then(|p| text(p, "identity_key_id"));
    families.contains(&row.family) && row.author.is_some() && about.is_some() && about != row.author
}

/// The keys held rows add to `agent`, by somebody else than the agent.
async fn added_to<D>(dir: &D, agent: &Key) -> Result<BTreeSet<Key>, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let ids: Vec<RowId> = rows::select(dir, &RowSelector::OccurrenceKey(agent.clone()))
        .await?
        .into_iter()
        .collect();
    let family = family_id(OCCURRENCE_FAMILY);
    Ok(rows::heads(dir, &ids)
        .await?
        .values()
        .filter(|h| h.family == family && h.identity_key_id.as_ref() == Some(agent))
        .filter(|h| h.author.as_ref() != Some(agent))
        .filter_map(|h| h.occurrence_key_id.clone())
        .filter(|k| k != agent)
        .collect())
}

fn backend(e: impl std::fmt::Display) -> Error {
    Error::Backend(format!("an agent's further keys: {e}"))
}

// -------------------------------------------------------- whether it counts

/// An answer read over rows this node may not hold yet.
enum Read<T> {
    Is(T),
    Not,
    Waits(Vec<RowId>),
}

/// How far an end of a key reaches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reach {
    /// The rows in its past, and those a later adding puts back.
    Evicted,
    /// The rows in its past.
    Past,
    /// The rows in its past asserted before this instant, ms.
    Before(i64),
    /// None.
    Nothing,
}

struct End {
    row: RowId,
    reach: Reach,
    /// Where an eviction is placed.
    at: Option<OwedScope>,
    /// The end and every row it reaches by naming it.
    past: BTreeSet<RowId>,
    /// Whether it names as many rows held good as a row can. Then there may be
    /// others.
    names_no_more: bool,
    /// Where it is not told yet whether this end counts, or how far it reaches,
    /// the row that decides.
    waits_on: Option<RowId>,
}

impl End {
    async fn new<D>(
        dir: &D,
        row: RowId,
        reach: Reach,
        at: Option<OwedScope>,
        mut waits_on: Option<RowId>,
    ) -> Result<Self, rows::Error>
    where
        D: FederationDirectory + ?Sized,
    {
        let (trusted, others) = named_by_end(dir, &row).await?;
        if waits_on.is_none() {
            // It waits for none of the rows it only trusts
            // (`seats::trusted_names`).
            waits_on = missing(dir, &rows::past(dir, &others).await?).await?;
        }
        Ok(Self {
            row,
            reach,
            at,
            past: past_of(dir, row).await?,
            names_no_more: trusted.len() >= TRUSTED_THROUGH_MAX,
            waits_on,
        })
    }
}

/// What the rows held say of one further key under the owner the agent has.
struct Seat {
    /// The rows by which that owner added it. Never empty.
    addings: Vec<Place>,
    /// The owner's evictions of it, and its own ends.
    ends: Vec<End>,
    /// Rows a further adding waits on.
    waits: Vec<RowId>,
}

/// One adding of a key by the owner the agent has.
struct Place {
    by: Adding,
    /// The ends of the key it has in its past: the owner knew of them.
    after: BTreeSet<RowId>,
}

fn read_failed(e: AudienceError) -> rows::Error {
    match e {
        AudienceError::Gather(e) => e,
        e => rows::Error::Directory(Box::new(backend(e))),
    }
}

/// Who owns an agent.
struct Owner {
    person: Key,
    /// The live bindings they own it by.
    bindings: Vec<RowId>,
}

/// The person who owns `agent` now. The readings that tell the keys of an agent
/// ask it several times each, so it is kept as they are.
fn owner_of<'a, D>(dir: &'a D, agent: &'a Key) -> Asked<'a, Arc<Read<Owner>>, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let read = move || -> Asked<'a, Read<Owner>, rows::Error> { Box::pin(owner_read(dir, agent)) };
    let question = format!("owner of {agent}");
    Box::pin(rows::answered(dir, question, read))
}

async fn owner_read<D>(dir: &D, agent: &Key) -> Result<Read<Owner>, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let read = audience::live_owner_bindings(dir, agent).await;
    let (owner, bindings) = match read.map_err(read_failed)? {
        (OwnerRead::Owner(o), bindings) => (o, bindings),
        (OwnerRead::NoOwner, _) => return Ok(Read::Not),
        (OwnerRead::Waiting(l), _) => return Ok(Read::Waits(l)),
    };
    match audience::person_of_owner(dir, &owner).await {
        Ok(person) => Ok(Read::Is(Owner { person, bindings })),
        Err(AudienceError::Waiting { lacks }) => Ok(Read::Waits(lacks)),
        Err(e) => Err(read_failed(e)),
    }
}

/// Whose keys decide what counts as said by `agent`: its own, its further ones,
/// and its owner's, who adds and ends those by any of their devices.
pub(crate) async fn decided_by<D>(dir: &D, agent: &Key) -> Result<BTreeSet<Key>, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut whose = added_to(dir, agent).await?;
    whose.insert(agent.clone());
    if let Read::Is(owner) = &*owner_of(dir, agent).await? {
        whose.insert(owner.person.clone());
    }
    Ok(whose)
}

/// Whether `owner` states the held row `id` as its author, by a key that
/// speaks for them on it.
async fn owner_states<D>(dir: &D, id: &RowId, owner: &Key) -> Result<Read<()>, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let Loaded::Row(r) = rows::load_row(dir, id).await? else {
        return Ok(Read::Not);
    };
    if r.author.as_ref() != Some(owner) {
        return Ok(Read::Not);
    }
    let mut waits = Vec::new();
    for v in r.voices.iter().filter(|v| v.iss == *owner) {
        match authority::speaks_for(dir, &r, &v.key, owner, &[]).await? {
            Speaks::Yes { party } if party == *owner => return Ok(Read::Is(())),
            Speaks::Yes { .. } | Speaks::No => {}
            Speaks::NotYet { waits_on } => waits.push(waits_on),
        }
    }
    Ok(if waits.is_empty() {
        Read::Not
    } else {
        Read::Waits(waits)
    })
}

/// What is held of `key` as a further key of `agent`, under the owner the agent
/// has: the same for every row the key signs.
fn seat_of<'a, D>(
    dir: &'a D,
    agent: &'a Key,
    key: &'a Key,
) -> Asked<'a, Arc<Read<Seat>>, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let read = move || -> Asked<'a, Read<Seat>, rows::Error> {
        Box::pin(async move {
            match &*owner_of(dir, agent).await? {
                Read::Is(owner) => seat_under(dir, agent, key, &owner.person).await,
                Read::Not => Ok(Read::Not),
                Read::Waits(l) => Ok(Read::Waits(l.clone())),
            }
        })
    };
    Box::pin(rows::answered(
        dir,
        format!("seat of {key} under {agent}"),
        read,
    ))
}

async fn seat_under<D>(
    dir: &D,
    agent: &Key,
    key: &Key,
    owner: &Key,
) -> Result<Read<Seat>, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut addings = Vec::new();
    let mut waits = Vec::new();
    for (a, proof) in addings_to(dir, key, agent).await?.iter() {
        if a.by != *owner {
            continue;
        }
        match proof {
            Proof::Yes => match owner_states(dir, &a.row, owner).await? {
                Read::Is(()) => addings.push(a.clone()),
                Read::Not => {}
                Read::Waits(l) => waits.extend(l),
            },
            Proof::No => {}
            Proof::Waits(_) => waits.push(a.row),
        }
    }
    if addings.is_empty() {
        return Ok(if waits.is_empty() {
            Read::Not
        } else {
            Read::Waits(waits)
        });
    }
    let mut ends = evictions_of(dir, agent, key, owner).await?;
    match seats::key_ends_of(dir, key).await {
        Ok(own) => {
            for e in own {
                let reach = match e.bound {
                    Some(t) => Reach::Before(t),
                    None if e.revocation => Reach::Nothing,
                    None => Reach::Past,
                };
                ends.push(End::new(dir, e.row, reach, None, None).await?);
            }
        }
        Err(e) => return Ok(Read::Waits(vec![authority::waits_on(e, addings[0].row)?])),
    }
    let mut places = Vec::new();
    for by in addings {
        let after = if ends.is_empty() {
            BTreeSet::new()
        } else {
            let past = past_of(dir, by.row).await?;
            ends.iter()
                .map(|e| e.row)
                .filter(|e| past.contains(e))
                .collect()
        };
        places.push(Place { by, after });
    }
    Ok(Read::Is(Seat {
        addings: places,
        ends,
        waits,
    }))
}

/// The evictions of `key` from `agent` by `owner`.
async fn evictions_of<D>(
    dir: &D,
    agent: &Key,
    key: &Key,
    owner: &Key,
) -> Result<Vec<End>, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = Vec::new();
    for voices in voices_about(dir, &family_id(OCCURRENCE_REVOCATION_PREFIX), key).await? {
        let (row, p) = (voices[0].row_id, &voices[0].payload);
        if text(p, "identity_key_id").as_ref() != Some(agent)
            || text(p, "occurrence_key_id").as_ref() != Some(key)
        {
            continue;
        }
        let waits_on = match owner_states(dir, &row, owner).await? {
            Read::Is(()) => None,
            Read::Not => continue,
            Read::Waits(l) => Some(l.first().copied().unwrap_or(row)),
        };
        out.push(End::new(dir, row, Reach::Evicted, scope_stated(p), waits_on).await?);
    }
    Ok(out)
}

async fn past_of<D>(dir: &D, row: RowId) -> Result<BTreeSet<RowId>, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    rows::past(dir, &BTreeSet::from([row])).await
}

/// The past of `row`, itself left out: it may only be offered.
async fn past_named<D>(dir: &D, row: &PRow) -> Result<BTreeSet<RowId>, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    rows::past(dir, &row.names.iter().copied().collect()).await
}

/// The rows an end names as held good, and the others it names.
async fn named_by_end<D>(
    dir: &D,
    end: &RowId,
) -> Result<(BTreeSet<RowId>, BTreeSet<RowId>), rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let (mut trusted, mut others) = (BTreeSet::new(), BTreeSet::new());
    for st in dir.edition2_voices(end).await? {
        for n in rows::decode_statement(&st)
            .into_iter()
            .flat_map(|v| v.names)
        {
            let of = if n.role == "trusted_through" {
                &mut trusted
            } else {
                &mut others
            };
            of.insert(n.row);
        }
    }
    Ok((trusted, others))
}

/// The first of `ids` that is neither held nor erased here.
async fn missing<D>(dir: &D, ids: &BTreeSet<RowId>) -> Result<Option<RowId>, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let asked: Vec<RowId> = ids.iter().copied().collect();
    let held = rows::heads(dir, &asked).await?;
    for id in asked {
        if !held.contains_key(&id) && !withdrawals::erased(dir, &id).await? {
            return Ok(Some(id));
        }
    }
    Ok(None)
}

impl Seat {
    /// Whether every end of the key reaches `row`: yes, no, or the row that
    /// decides and is not held.
    async fn reaches<D>(&self, dir: &D, row: &PRow) -> Result<Read<()>, rows::Error>
    where
        D: FederationDirectory + ?Sized,
    {
        for e in &self.ends {
            let within = e.past.contains(&row.id);
            let counts = match e.reach {
                Reach::Evicted => within || self.put_back(dir, e, row).await?,
                Reach::Past => within,
                Reach::Before(t) => within && row.asserted_at_ms < t,
                Reach::Nothing => false,
            };
            if counts {
                continue;
            }
            if within || e.reach == Reach::Nothing {
                return Ok(e.waits_on.map_or(Read::Not, |w| Read::Waits(vec![w])));
            }
            // A row of its own past that is not held may be the adding it
            // stands on.
            let lacks = match e.waits_on {
                Some(w) => Some(w),
                None => missing(dir, &past_named(dir, row).await?).await?,
            };
            let lacks = lacks.or(self
                .waits
                .first()
                .copied()
                .filter(|_| e.reach == Reach::Evicted));
            return Ok(lacks.map_or(Read::Not, |w| Read::Waits(vec![w])));
        }
        Ok(Read::Is(()))
    }

    /// Whether `row` has an adding in its past that has the eviction `e` in its
    /// own: the owner added the key again knowing of it.
    async fn put_back<D>(&self, dir: &D, e: &End, row: &PRow) -> Result<bool, rows::Error>
    where
        D: FederationDirectory + ?Sized,
    {
        let later: BTreeSet<RowId> = self
            .addings
            .iter()
            .filter(|a| a.after.contains(&e.row))
            .map(|a| a.by.row)
            .collect();
        if later.is_empty() || row.names.iter().any(|n| later.contains(n)) {
            return Ok(!later.is_empty());
        }
        Ok(!later.is_disjoint(&past_named(dir, row).await?))
    }

    /// Whether no end of the key speaks against `row`, though one need not
    /// reach it: one that names as many rows as it can may have left it out for
    /// that alone, and one that names fewer names all that is held good.
    fn may_have_left_out(&self, row: &PRow) -> bool {
        self.ends.iter().all(|e| {
            let in_time = match e.reach {
                Reach::Evicted | Reach::Past => true,
                Reach::Before(t) => row.asserted_at_ms < t,
                Reach::Nothing => false,
            };
            in_time && (e.names_no_more || e.past.contains(&row.id))
        })
    }

    /// The adding the key stands on at `now_ms`: it covers the instant and has
    /// every eviction in its past. Of several, one placed at `federation`
    /// (whoever a row reaches can have it), then one at `self`, then the
    /// newest. `None` for a key that ended itself.
    fn stands_on(&self, now_ms: u64) -> Option<&Adding> {
        self.in_force(now_ms).max_by_key(|a| {
            let reach = match a.at {
                Some(OwedScope::Federation) => 2,
                Some(OwedScope::SelfScope) => 1,
                _ => 0,
            };
            (reach, a.from_ms, a.row)
        })
    }

    /// The addings that cover `now_ms` and have every eviction in their past.
    /// None once the key has ended itself.
    fn in_force(&self, now_ms: u64) -> impl Iterator<Item = &Adding> {
        self.unbroken().filter(move |a| a.covers(now_ms))
    }

    /// The addings since the key was last taken out, those that ran out among
    /// them: each has every eviction in its past. None once the key has ended
    /// itself.
    fn unbroken(&self) -> impl Iterator<Item = &Adding> {
        let ended_itself = self.ends.iter().any(|e| e.reach != Reach::Evicted);
        self.addings
            .iter()
            .filter(move |_| !ended_itself)
            .filter(|a| self.ends.iter().all(|e| a.after.contains(&e.row)))
            .map(|a| &a.by)
    }
}

/// **Does `key`, on `row`, speak as the agent `agent`?** The arm of
/// [`authority::speaks_for`] for a row signed as an agent by another key than
/// its first.
///
/// # Errors
/// A read failure.
pub(super) fn speaks<'a, D>(
    dir: &'a D,
    row: &'a PRow,
    key: &'a Key,
    agent: &'a Key,
) -> Asked<'a, Speaks, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    Box::pin(async move {
        let not_yet = |l: &[RowId]| Speaks::NotYet {
            waits_on: l.first().copied().unwrap_or(row.id),
        };
        let at_ms = u64::try_from(row.asserted_at_ms).unwrap_or(0);
        let of = match identity_ref_thumbprint(key) {
            Some(kid) => key_of_agent(dir, &kid, agent, at_ms).await?,
            None => return Ok(Speaks::No),
        };
        if of != KeyOfAgent::Yes {
            return Ok(not_yet(&[]));
        }
        let seat = seat_of(dir, agent, key).await?;
        let seat = match &*seat {
            Read::Is(s) => s,
            Read::Not => return Ok(Speaks::No),
            Read::Waits(l) => return Ok(not_yet(l)),
        };
        Ok(match seat.reaches(dir, row).await? {
            Read::Is(()) => Speaks::Yes {
                party: agent.clone(),
            },
            Read::Not => Speaks::No,
            Read::Waits(l) => not_yet(&l),
        })
    })
}

/// **Does what `key` signed on `row` as `agent` outlast the key**, for a place
/// of the agent that went by it before? Asked where [`speaks`] says no. It does
/// where no end of the key speaks against it: the one who ended the key named as
/// many rows as an end can (64), or the agent has another owner now, who has not
/// added the key. It does not where an end names fewer rows and not this one, as
/// for a key somebody else may have used.
///
/// # Errors
/// A read failure.
pub(super) async fn outlasts_its_key<D>(
    dir: &D,
    row: &PRow,
    key: &Key,
    agent: &Key,
) -> Result<bool, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    Ok(match &*seat_of(dir, agent, key).await? {
        Read::Is(seat) => seat.may_have_left_out(row),
        Read::Not => true,
        Read::Waits(_) => false,
    })
}

// ----------------------------------------------------------------- the list

/// A further key of an agent, as its owner's rows have it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentKey {
    /// The key.
    pub key: Key,
    /// The row that adds it: the one it stands on now, else the newest.
    pub occurrence: RowId,
    /// When that row was asserted, ms.
    pub added_at_ms: u64,
    /// When its term ends, ms, where it states one.
    pub valid_until_ms: Option<u64>,
    /// Whether what it signs as the agent now counts.
    pub live: bool,
    /// Where the rows that add it, and count now, are placed. It is owed one at
    /// each of [`scopes_owed`]. Empty for a key that is not live.
    pub placed_at: BTreeSet<OwedScope>,
    /// The rows that end it: the owner's evictions and its own ends, an
    /// eviction the owner has added it again after among them.
    pub ended_by: Vec<RowId>,
}

fn waiting<T>(lacks: Vec<RowId>) -> Result<T, AskError> {
    Err(AskError::Waiting {
        lacks,
        not_presentable: Vec::new(),
    })
}

/// **The further keys of `agent`** its owner has added, live or ended, in key
/// order: one per place it runs in beside its first. The agent's first key is
/// not among them. Empty for an agent with no live owner, and for an identity
/// that is no agent's.
///
/// # Errors
/// [`AskError::Waiting`] where a row the answer needs is not held; read
/// failures.
pub async fn keys_of_agent<D>(dir: &D, agent: &Key, now_ms: u64) -> Result<Vec<AgentKey>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let keys = added_to(dir, agent).await?;
    if keys.is_empty() || !is_agent(dir, agent).await? {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for key in keys {
        let seat = seat_of(dir, agent, &key).await?;
        let seat = match &*seat {
            Read::Is(s) => s,
            Read::Not => continue,
            Read::Waits(l) => return waiting(l.clone()),
        };
        let on = seat.stands_on(now_ms);
        let addings = seat.addings.iter().map(|a| &a.by);
        let newest = addings.max_by_key(|a| (a.from_ms, a.row));
        let Some(a) = on.or(newest) else { continue };
        out.push(AgentKey {
            key,
            occurrence: a.row,
            added_at_ms: a.from_ms,
            valid_until_ms: a.until_ms,
            live: on.is_some(),
            placed_at: seat.in_force(now_ms).filter_map(|a| a.at.clone()).collect(),
            ended_by: seat.ends.iter().map(|e| e.row).collect(),
        });
    }
    Ok(out)
}

/// **The agent `key` signs as at `now_ms`, and the row it stands on**, which a
/// row it signs cites (`refs.also.cites`), so that the adding is in that row's
/// past. `None` for an agent's first key, for a key that is no agent's further
/// key now, and for a key of two agents.
///
/// # Errors
/// As [`keys_of_agent`].
pub async fn agent_of_key<D>(
    dir: &D,
    key: &Key,
    now_ms: u64,
) -> Result<Option<(Key, RowId)>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut found: Option<(Key, RowId)> = None;
    for agent in agents_named(dir, key).await? {
        let seat = seat_of(dir, &agent, key).await?;
        let on = match &*seat {
            Read::Is(s) => s.stands_on(now_ms).map(|a| a.row),
            Read::Not => None,
            Read::Waits(l) => return waiting(l.clone()),
        };
        if let Some(row) = on {
            if found.replace((agent, row)).is_some() {
                return Ok(None);
            }
        }
    }
    Ok(found)
}

/// **The rows by which `key` is a further key of `agent` without a break**: all
/// that add it since it was last taken out, also those that ran out since. Its
/// place is one of the agent's from the first of them on. Empty for a key that
/// is taken out, and for one nobody added.
///
/// # Errors
/// As [`keys_of_agent`].
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn added_by<D>(dir: &D, agent: &Key, key: &Key) -> Result<Vec<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    match &*seat_of(dir, agent, key).await? {
        Read::Is(seat) => Ok(seat.unbroken().map(|a| a.row).collect()),
        Read::Not => Ok(Vec::new()),
        Read::Waits(l) => waiting(l.clone()),
    }
}

// -------------------------------------------------------- its content keys

/// A live key of an agent whose content-KEM keys its owner has stated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentKey {
    /// The key.
    pub key: Key,
    /// The owner's row that states them. A grant to the key names it
    /// (`refs.also.cites`), so that the grant's own past says whose key it is.
    pub occurrence: RowId,
    /// When the owner stated them, POSIX ms.
    pub stated_at_ms: u64,
    /// The X25519 half, base64.
    pub x25519: String,
    /// The ML-KEM-768 half, base64.
    pub ml_kem_768: String,
}

/// The live keys of an agent, by whether content can be wrapped to them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContentKeys {
    /// Those with content keys, in key order.
    pub keys: Vec<ContentKey>,
    /// Those with none stated: nothing is given to them, and never plaintext.
    pub keyless: Vec<Key>,
}

impl ContentKey {
    /// The store the key lives in: the one that made these content keys.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub(crate) fn store(&self) -> super::agent_record_notes::StoreMark {
        super::agent_record_notes::StoreMark::of(&self.x25519, &self.ml_kem_768)
    }

    /// What the row of `voices` states of the content keys of `key`.
    fn of(key: &Key, voices: &[AdmittedRow]) -> Option<Self> {
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        let v = voices.first()?;
        let kem = v.payload.get_text("encryption_pubkeys")?;
        let half = |m: &str| {
            kem.get_text(m)
                .and_then(Value::as_bytes)
                .map(|b| B64.encode(b))
        };
        Some(Self {
            key: key.clone(),
            occurrence: v.row_id,
            stated_at_ms: v.asserted_at_ms,
            x25519: half("x25519")?,
            ml_kem_768: half("ml_kem_768")?,
        })
    }
}

/// The content keys of the agent's first key: the newest row in force by which
/// `owner` states them, which the agent states too.
async fn own_content_key<D>(
    dir: &D,
    agent: &Key,
    owner: &Key,
    now_ms: u64,
) -> Result<Read<ContentKey>, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let kept = rows::proof_state(dir).await;
    let mut found: Option<ContentKey> = None;
    let mut waits = Vec::new();
    for voices in voices_about(dir, OCCURRENCE_FAMILY, agent).await? {
        let (v, p) = (&voices[0], &voices[0].payload);
        let until = p.get_text("valid_until").and_then(Value::as_u64);
        let of_itself = v.row_type == attestation_type::SCORES
            && v.author.as_ref() == Some(owner)
            && text(p, "identity_key_id").as_ref() == Some(agent)
            && text(p, "occurrence_key_id").as_ref() == Some(agent)
            && text(p, "device_class").as_deref() == Some(DEVICE_CLASS)
            && v.asserted_at_ms <= now_ms
            && until.is_none_or(|u| now_ms < u);
        let Some(stated_here) = ContentKey::of(agent, &voices).filter(|_| of_itself) else {
            continue;
        };
        let by_agent = |v: &AdmittedRow| v.iss == *agent && identity_ref(&v.kid) == *agent;
        if !stated(dir, kept.as_deref(), &voices, by_agent).await? {
            waits.push(v.row_id);
            continue;
        }
        match owner_states(dir, &v.row_id, owner).await? {
            Read::Is(()) => {}
            Read::Not => continue,
            Read::Waits(l) => {
                waits.extend(l);
                continue;
            }
        }
        let at = |k: &ContentKey| (k.stated_at_ms, k.occurrence);
        if found.as_ref().is_none_or(|f| at(f) < at(&stated_here)) {
            found = Some(stated_here);
        }
    }
    Ok(match found {
        Some(k) => Read::Is(k),
        None if waits.is_empty() => Read::Not,
        None => Read::Waits(waits),
    })
}

/// **The keys content of `agent`'s own is wrapped to** (CC 4.4.3.16): its first
/// key and each further key its owner has added and not ended, with the
/// content-KEM keys the owner states for it. Empty for an agent with no live
/// owner, and for an identity that is no agent's: then the node that holds the
/// content is the only one that reads it.
///
/// A key whose row is held and not proven yet is left out until it is.
///
/// # Errors
/// [`AskError::Waiting`] where the owner cannot be told yet; read failures.
pub async fn content_keys_of_agent<D>(
    dir: &D,
    agent: &Key,
    now_ms: u64,
) -> Result<ContentKeys, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = ContentKeys::default();
    if !is_agent(dir, agent).await? {
        return Ok(out);
    }
    let owned = owner_of(dir, agent).await?;
    let owner = match &*owned {
        Read::Is(o) => &o.person,
        Read::Not => return Ok(out),
        Read::Waits(l) => return waiting(l.clone()),
    };
    match own_content_key(dir, agent, owner, now_ms).await? {
        Read::Is(k) => out.keys.push(k),
        Read::Not | Read::Waits(_) => out.keyless.push(agent.clone()),
    }
    for key in added_to(dir, agent).await? {
        let seat = seat_of(dir, agent, &key).await?;
        let Read::Is(seat) = &*seat else { continue };
        if seat.stands_on(now_ms).is_none() {
            continue;
        }
        let stated = seat
            .in_force(now_ms)
            .filter_map(|a| ContentKey::of(&key, &a.voices))
            .max_by_key(|k| (k.stated_at_ms, k.occurrence));
        match stated {
            Some(k) => out.keys.push(k),
            None => out.keyless.push(key),
        }
    }
    out.keys.sort_by(|a, b| a.key.cmp(&b.key));
    out.keyless.sort();
    Ok(out)
}

/// One key the records of an agent are opened by: the agent's own, or a device
/// of its owner's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Reader {
    /// The key, and the content keys stated for it.
    pub(crate) key: ContentKey,
    /// Whose key it is: the agent's, or its owner's.
    pub(crate) voice: Key,
    /// The rows a grant to it cites, so that whose key it is stands in the
    /// grant's own past.
    pub(crate) roster: Vec<RowId>,
    /// A device of the owner's that was taken off their list and is on it
    /// again: it is given what is written from then on, and nothing earlier by
    /// itself.
    pub(crate) returned: bool,
}

impl Reader {
    /// A live key of the agent's.
    pub(crate) fn of_agent(agent: &Key, key: &ContentKey) -> Self {
        Self {
            voice: agent.clone(),
            roster: vec![key.occurrence],
            key: key.clone(),
            returned: false,
        }
    }
}

/// **The devices of the agent's owner that read what it keeps** (CC 4.4.3.16,
/// CC 5.2): each live key of the person whose content keys are stated. A device
/// is no place of the agent: it writes none of its records. Empty for an agent
/// nobody owns, and while the owner or their list cannot be told: then they are
/// given what they lack once it can.
///
/// # Errors
/// Read failures.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn devices_of_owner<D>(dir: &D, agent: &Key) -> Result<Vec<Reader>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    let owned = owner_of(dir, agent).await?;
    let Read::Is(owner) = &*owned else {
        return Ok(Vec::new());
    };
    let person = &owner.person;
    let devices = match seats::devices_of(dir, person, false, seats::Reader::Everyone).await {
        Ok(d) => d,
        Err(AskError::Waiting { .. }) => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut out = Vec::new();
    for d in devices.into_iter().filter(|d| d.live) {
        let (Some(row), Some(x), Some(m)) = (d.occurrence_row, &d.x25519, &d.ml_kem_768) else {
            continue;
        };
        let Loaded::Row(stated) = rows::load_row(dir, &row).await? else {
            continue;
        };
        let mut roster = d.roster_heads;
        if !roster.contains(&row) {
            roster.push(row);
        }
        out.push(Reader {
            key: ContentKey {
                key: d.key,
                occurrence: row,
                stated_at_ms: u64::try_from(stated.asserted_at_ms).unwrap_or(0),
                x25519: B64.encode(x),
                ml_kem_768: B64.encode(m),
            },
            voice: person.clone(),
            roster,
            returned: d.returned,
        });
    }
    out.sort_by(|a, b| a.key.key.cmp(&b.key.key));
    Ok(out)
}

/// The binding by which `person` owned `agent`: whether `binding` is one of
/// theirs, ended or not.
///
/// # Errors
/// [`AskError::Waiting`] where it cannot be told yet; read failures.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn is_binding_of<D>(
    dir: &D,
    agent: &Key,
    binding: &RowId,
    person: &Key,
) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let Loaded::Row(row) = rows::load_row(dir, binding).await? else {
        return Ok(false);
    };
    let Some(by) = row
        .author
        .clone()
        .filter(|_| row.family == family_id(OWNERSHIP_PREFIX) && row.sub == *agent)
    else {
        return Ok(false);
    };
    audience::stand_for_one_person(dir, &by, person).await
}

// ------------------------------------------------------------------ writing

/// What the owner states of a key it adds to an agent ([`add`]).
#[derive(Clone, Debug)]
pub struct NewAgentKey<'a> {
    /// The agent's identity.
    pub agent: &'a str,
    /// The key added: an agent's key, whose record is held. The agent's
    /// identity itself for the row that states the first key's content keys.
    pub key: &'a str,
    /// Where the row is placed, one of [`scopes_owed`].
    pub at: &'a OwedScope,
    /// `asserted_at`, POSIX ms.
    pub asserted_at_ms: u64,
    /// `valid_until`, POSIX ms. `None` is indefinite.
    pub valid_until_ms: Option<u64>,
    /// The key's content-KEM keys `(x25519, ml_kem_768)`: those of the store
    /// it lives in, for content sealed to the agent. A key with none reads no
    /// content of the agent's another key wrote.
    pub encryption_pubkeys: Option<(&'a [u8], &'a [u8])>,
}

/// What a row the owner writes about a key of an agent stands on.
struct Standing {
    /// The agent's own first record (`refs.head`).
    head: RowId,
    /// The owner's live bindings of the agent, with where each is placed.
    bindings: Vec<(OwedScope, RowId)>,
    /// The rows that seat the signing key, where the owner signs by a device.
    seat: Vec<RowId>,
}

fn refused(token: &str, why: &str) -> PlanError {
    PlanError::Produce(Box::new(Error::InvalidArgument(format!("{token}: {why}"))))
}

/// The owner's live bindings of an agent, with where each is placed.
async fn placed<D>(dir: &D, owner: &Owner) -> Result<Vec<(OwedScope, RowId)>, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = Vec::new();
    for id in &owner.bindings {
        if let Loaded::Row(r) = rows::load_row(dir, id).await? {
            if let Some(at) = r.payload.as_ref().and_then(scope_stated) {
                out.push((at, *id));
            }
        }
    }
    Ok(out)
}

/// **The owner's live bindings of `agent`**, the one a row of the agent's own at
/// `self` names as its head (CC 2.4.1.1) first: one placed at `self`, or at
/// `federation`, before one at a cohort the owner's other nodes may not have.
/// Empty for an agent no one owns.
///
/// # Errors
/// [`AskError::Waiting`] where the owner cannot be told yet; read failures.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn bindings_of<D>(dir: &D, agent: &Key) -> Result<Vec<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let owned = owner_of(dir, agent).await?;
    let mut bound = match &*owned {
        Read::Is(o) => placed(dir, o).await?,
        Read::Not => return Ok(Vec::new()),
        Read::Waits(l) => return waiting(l.clone()),
    };
    let reach = |at: &OwedScope| match at {
        OwedScope::SelfScope => 2,
        OwedScope::Federation => 1,
        _ => 0,
    };
    bound.sort_by_key(|(at, id)| std::cmp::Reverse((reach(at), *id)));
    Ok(bound.into_iter().map(|(_, id)| id).collect())
}

/// **Whether `binding` is one by which somebody else owned `agent` than the
/// person who owns it now** (CC 6.1.5.3): what the agent kept under it is that
/// person's. No where nobody owns the agent now, where the binding is one of the
/// owner's of today, ended or not, and where it is not held: nothing is let go
/// on a guess.
///
/// # Errors
/// [`AskError::Waiting`] where it cannot be told yet whether the two are one
/// person; read failures.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn is_of_another_owner<D>(
    dir: &D,
    agent: &Key,
    binding: &RowId,
) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let owned = owner_of(dir, agent).await?;
    let Read::Is(now) = &*owned else {
        return Ok(false);
    };
    if now.bindings.contains(binding) {
        return Ok(false);
    }
    let heads = rows::heads(dir, &[*binding]).await?;
    let author = heads
        .get(binding)
        .filter(|h| h.family == family_id(OWNERSHIP_PREFIX))
        .and_then(|h| h.author.clone());
    match author {
        Some(then) => Ok(!audience::stand_for_one_person(dir, &then, &now.person).await?),
        None => Ok(false),
    }
}

async fn standing<D>(dir: &D, pen: &Pen, agent: &Key) -> Result<Standing, PlanError>
where
    D: FederationDirectory + ?Sized,
{
    let head = match current_roster_head(dir, agent).await? {
        Some(head) if is_agent(dir, agent).await? => head,
        _ => {
            return Err(refused(
                "identity:occurrence",
                "no key record held says the identity is an agent's",
            ))
        }
    };
    let owned = owner_of(dir, agent).await?;
    let owner = match &*owned {
        Read::Is(owner) if owner.person == pen.iss => owner,
        Read::Is(_) => {
            return Err(refused(
                AGENT_OCCURRENCE_NOT_OWNER_AUTHORED,
                "the signer is not the agent's owner (CC 3.3.6)",
            ))
        }
        Read::Not => {
            return Err(refused(
                AGENT_OCCURRENCE_UNOWNED,
                "the agent has no live owner (CC 3.3.6)",
            ))
        }
        Read::Waits(l) => return Err(waiting::<()>(l.clone()).unwrap_err().into()),
    };
    Ok(Standing {
        head,
        bindings: placed(dir, owner).await?,
        seat: party::seating_cites(dir, pen).await?,
    })
}

/// **Where a further key of `agent` is owed its rows** (CC 5.4.6, "an
/// occurrence follows its bindings"): `self`, and each cohort a live owner
/// binding of the agent is placed at. Empty for an agent with no live owner.
///
/// # Errors
/// [`PlanError::Read`].
pub async fn scopes_owed<D>(dir: &D, agent: &Key) -> Result<BTreeSet<OwedScope>, PlanError>
where
    D: FederationDirectory + ?Sized,
{
    let owned = owner_of(dir, agent).await?;
    let bound = match &*owned {
        Read::Is(o) => placed(dir, o).await?,
        Read::Not => return Ok(BTreeSet::new()),
        Read::Waits(l) => return Err(waiting::<()>(l.clone()).unwrap_err().into()),
    };
    Ok(bound
        .into_iter()
        .map(|(at, _)| at)
        .chain([OwedScope::SelfScope])
        .collect())
}

/// Whether whoever has a row placed at `at` can have one placed at `other`.
fn within_reach(at: &OwedScope, other: Option<&OwedScope>) -> bool {
    other.is_some_and(|o| o == at || *o == OwedScope::Federation)
}

/// **THE ROW THAT ADDS A FURTHER KEY TO AN AGENT** (CC 3.3.6), over the rows
/// held: the draft of the owner's statement, for `pen` to sign (the owner's
/// first key, or a device of theirs). The added key's own statement is
/// [`produce::further_voice`] over it; the key counts once both are held.
///
/// It names the agent's own first record (`refs.head`) and, in
/// `refs.also.cites`, the owner binding placed where the row is (or at
/// `federation`), the key's record, the owner's evictions of the key, and what
/// seats the signing key. So a key that was evicted returns by a row that knows
/// of it (CC 2.6.1.7).
///
/// With the agent's own identity as the key it is the row that states the
/// first key's content keys ([`content_keys_of_agent`]); it adds nothing.
///
/// # Errors
/// [`PlanError::Produce`] with `InvalidArgument`: `agent_occurrence_unowned`
/// for an agent with no live owner, or no binding at that cohort;
/// `agent_occurrence_not_owner_authored` for another signer; a key that is no
/// agent's, that ended itself, or whose eviction is placed where the row's
/// readers cannot have it (add a new key); a key with live further keys of its
/// own, a key another owner of the agent added before, a key that is a live one
/// of another agent, and an agent that is a
/// further key of another. [`PlanError::Read`].
pub async fn add<D>(dir: &D, pen: &Pen, new: &NewAgentKey<'_>) -> Result<Draft, PlanError>
where
    D: FederationDirectory + ?Sized,
{
    let (agent, key) = (new.agent.to_owned(), new.key.to_owned());
    let on = standing(dir, pen, &agent).await?;
    let refuse = |why: &str| refused("identity:occurrence", why);
    let record = match current_roster_head(dir, &key).await? {
        Some(record) if is_agent(dir, &key).await? => record,
        _ => {
            return Err(refuse(
                "no key record held says the added key is an agent's",
            ))
        }
    };
    if !seats::key_ends_of(dir, &key).await?.is_empty() {
        return Err(refuse("the key has ended itself: add a new key"));
    }
    if key != agent {
        // One agent has one list of keys, and a key is on one list. The places
        // of an agent that is added to another would go on as the agent it was.
        let now_ms = new.asserted_at_ms;
        let its_own = keys_of_agent(dir, &key, now_ms).await?;
        if its_own.iter().any(|k| k.live) {
            return Err(refuse(
                "the key is an agent that runs in other places too: end those keys first",
            ));
        }
        if let Some((of, _)) = agent_of_key(dir, &agent, now_ms).await? {
            return Err(refuse(&format!(
                "the agent is itself a place of {of}: add the key to that one"
            )));
        }
        // Until the Kernel reads each row by the owner of its time, adding the key
        // would hold good what it signed while no owner stood behind it.
        let earlier = addings_to(dir, &key, &agent).await;
        let earlier = earlier.map_err(rows::Error::from)?;
        if earlier
            .iter()
            .any(|(a, p)| a.by != pen.iss && *p != Proof::No)
        {
            return Err(refuse(
                "another owner of the agent added the key before: make a new key for the place",
            ));
        }
        match agent_of_key(dir, &key, now_ms).await? {
            Some((of, _)) if of != agent => {
                return Err(refuse(&format!(
                    "the key is a place of {of}, and would sign as neither: end it there first"
                )))
            }
            _ => {}
        }
    }
    let binding = on
        .bindings
        .iter()
        .filter(|(at, _)| within_reach(new.at, Some(at)))
        .max_by_key(|(at, id)| (at == new.at, *id))
        .ok_or_else(|| {
            refused(
                AGENT_OCCURRENCE_UNOWNED,
                "no owner binding of the agent is placed at that cohort (CC 5.4.6)",
            )
        })?;
    let mut cites = on.seat;
    cites.push(binding.1);
    if key != agent {
        cites.push(record);
    }
    for e in evictions_of(dir, &agent, &key, &pen.iss).await? {
        if !within_reach(new.at, e.at.as_ref()) {
            return Err(refuse(
                "the key was evicted at another cohort, which this row cannot name: add a new key",
            ));
        }
        cites.push(e.row);
    }
    let (at, for_key_id) = match new.at {
        OwedScope::Addressed(contact) => (BindingScope::SelfScope, Some(contact.as_str())),
        at => (
            at.binding_scope()
                .ok_or_else(|| PlanError::Unsupported(format!("no row is placed at {at:?}")))?,
            None,
        ),
    };
    let cites: Vec<Digest32> = cites.iter().map(|r| r.0).collect();
    Ok(produce::occurrence(
        pen,
        &Occurrence {
            kind: OccurrenceKind::KeyOfAgent,
            identity_key_id: new.agent,
            occurrence_key_id: new.key,
            device_class: DEVICE_CLASS,
            asserted_at_ms: new.asserted_at_ms,
            valid_until_ms: new.valid_until_ms,
            hardware_attestation: None,
            encryption_pubkeys: new.encryption_pubkeys,
            transport: None,
            dial_hints: &[],
            head: &on.head.0,
            further_heads: &[],
            cites: &cites,
            room_binding_xwing_pubkey: None,
            for_key_id,
            at,
        },
    )?)
}

/// **THE ROWS THAT END A FURTHER KEY OF AN AGENT** (CC 3.3.6,
/// `identity:occurrence_revocation`), over the rows held: drafts of the owner's
/// statements, for `pen` to sign; each counts by that one statement. One row at
/// `federation` where the owner added the key there (everybody can have it),
/// else one at each cohort the key was added at.
///
/// `trusted` are the rows of the key the owner still stands by, at most 64
/// (`refs.trusted_through`): what it signed and the end does not name, or have
/// in its past, counts for nobody afterwards. `None` names the newest of
/// everything held ([`party::trusted_through_of`]), which is right only where
/// nobody else used the key. For a key somebody may have taken it is the rows
/// from before that, or none.
///
/// # Errors
/// As [`add`]; `InvalidArgument` for a key the owner has not added, and for more
/// than 64 rows.
pub async fn end<D>(
    dir: &D,
    pen: &Pen,
    agent: &str,
    key: &str,
    trusted: Option<&[RowId]>,
    asserted_at_ms: u64,
) -> Result<Vec<Draft>, PlanError>
where
    D: FederationDirectory + ?Sized,
{
    let (agent, key) = (agent.to_owned(), key.to_owned());
    let on = standing(dir, pen, &agent).await?;
    let seat = seat_of(dir, &agent, &key).await?;
    let addings = match &*seat {
        Read::Is(seat) => &seat.addings,
        Read::Not => {
            return Err(refused(
                "identity:occurrence_revocation",
                "the owner has not added the key to the agent",
            ))
        }
        Read::Waits(l) => return Err(waiting::<()>(l.clone()).unwrap_err().into()),
    };
    let mut placed: BTreeMap<&OwedScope, Vec<Digest32>> = BTreeMap::new();
    for a in addings.iter().map(|a| &a.by) {
        if let Some(at) = &a.at {
            placed.entry(at).or_default().push(a.row.0);
        }
    }
    if placed.contains_key(&OwedScope::Federation) {
        placed.retain(|at, _| **at == OwedScope::Federation);
    }
    let trusted = match trusted {
        Some(t) => t.to_vec(),
        None => party::trusted_through_of(dir, &key).await?,
    };
    let trusted: Vec<Digest32> = trusted.iter().map(|r| r.0).collect();
    let mut out = Vec::new();
    for (at, mut cites) in placed {
        cites.extend(on.seat.iter().map(|r| r.0));
        let bound = on
            .bindings
            .iter()
            .filter(|(b, _)| within_reach(at, Some(b)));
        cites.extend(bound.map(|(_, id)| id.0));
        let (placement, for_key_id) = match at {
            OwedScope::Addressed(contact) => (GrantPlacement::SelfScope, Some(contact.as_str())),
            at => (
                at.grant_placement()
                    .ok_or_else(|| PlanError::Unsupported(format!("no row is placed at {at:?}")))?,
                None,
            ),
        };
        out.push(produce::evict_device(
            pen,
            &Eviction {
                placement,
                identity_key_id: &agent,
                occurrence_key_id: &key,
                author: Some(&pen.iss),
                for_key_id,
                revoked_at_ms: asserted_at_ms,
                effective_at_ms: asserted_at_ms,
                head: &on.head.0,
                further_heads: &[],
                cites: &cites,
                trusted_through: &trusted,
                asserted_at_ms,
            },
        )?);
    }
    Ok(out)
}
