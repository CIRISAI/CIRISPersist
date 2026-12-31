//! v63.8.0 (CC 3.3.6, CC 3.3.13, CC 4.4.3.4, CC 4.4.3.16, CC 2.4.1.1,
//! CC 2.7.10) — **AN AGENT'S DURABLE RECORDS.** What an agent must still know
//! after a restart, in every place it runs in: who it is, its settings, the
//! consent it holds, what it remembers. A record is a NAME with content. Each
//! version of it is one signed row at the agent's own `self`, so the agent's
//! places exchange them as a person's devices exchange what the person keeps
//! there.
//!
//! THE ROW. `file:v1` at `cohort_scope: self`, `author` and `sub` the agent,
//! signed by the key of the place that wrote it. [`FORMAT`] says in clear that
//! it is such a row. Its bytes are sealed under a key made for this one
//! version; they are the name, the content, and what the writer says of itself
//! ([`Source`]): how far it had read the record, among other things.
//! `refs.head` is the owner's binding of the agent, so the row is at home on
//! the owner's nodes.
//!
//! IT NAMES NO OTHER VERSION in its `refs`. One that was replaced is dropped
//! whole in time, and "a row that names it as anything but its target waits"
//! on every node that never held it (CC 2.7.10): a place the agent comes to
//! run in later could never read the version that counts.
//!
//! WHO READS IT. The place that wrote it keeps the version's key. Every other
//! live key of the agent is given it by a `key_grant:content:v1` row naming the
//! record in `refs.also.cites`; a key added later is given the keys of all
//! records held, and so is a key that lives in another store now, those it
//! wrote itself among them. The owner's nodes carry these rows; their own devices
//! are given the keys too (below).
//!
//! WHICH VERSION COUNTS ([`read`]). A version replaces each one its writer had
//! read. What is left is the record: one version, or several where two places
//! wrote without knowing of each other, and the next write has read them all.
//! In what order the rows come makes no difference to that.
//!
//! A HOME THAT STARTS AGAIN. A home of the agent's is started over, or is given
//! another database: its key comes to an empty store. It is told nothing of
//! that, and sets itself up as a new agent. So a writer is a key in one store
//! ([`Writer`]): there the key has read none of what it wrote before, and
//! replaces none of it. And each version says where the agent's records began,
//! as far as its writer knew ([`Origin`]). The home of the agent's first key
//! begins them with the first one it writes, unless it has heard of an earlier
//! beginning; a further place names what it has heard. Of several versions that
//! count, one that names a later beginning than another was written by a home
//! that took itself for a new agent ([`Version::knew_nothing`]): in a node it
//! stands against nothing the agent says.
//!
//! FORGETTING is a version of its own, with a digest of the name and no
//! content. What was written without having read it counts for nothing, however
//! long the place that wrote it was away: it carries what the agent was asked
//! to forget. What is written once the forgetting is known stands. With it
//! every version held is withdrawn (CC 2.4.1.1) and dropped whole in every
//! place, the one that signed it included: an agent keeps no own copy of a
//! record ([`is_record`] is asked by [`super::disclosures`]). CC lets a signer
//! keep one, and it "gives way to every duty to delete"; what an agent was
//! asked to forget is that duty. The versions' keys and the record's name go
//! with them ([`settle`]); the forgetting stays.
//!
//! CLEARING. A version is not kept for good once another replaced it: the place
//! that replaced it withdraws it a day later. So a withdrawal the agent signed
//! says nothing of the record. Where one comes before the version that replaced
//! what it withdraws, the record is as it was until that version comes. One of
//! another hand (the owner's, a purge) takes the record away with it, and the
//! place that sees it says that the agent forgot the record: so what a place
//! that has not heard of it writes meanwhile counts for nothing.
//!
//! THE OWNER READS IT TOO ([`owners_records`]). Each device of the agent's owner
//! whose content keys are stated is given each version's key as the agent's own
//! keys are, and opens the versions it holds. It writes none, and keeps neither
//! a key nor a name. What the agent kept under another owner is not theirs: a
//! device opens the versions that name a binding of its own person.
//!
//! A KEY THAT IS ENDED. What a key wrote counts while it stands, and once it is
//! ended only as far as the end names it, which is 64 rows and what those name
//! ([`party::trusted_through_of`]): a place that wrote a thousand records would
//! take most of them with it. So what a place already showed of such a key goes
//! on counting there ([`read`]'s `shown`), and the place writes it again under
//! its own key ([`Versions::only_here`]), for the others and for those to come.
//! So does what it showed when its owner binds the agent anew. It does not where the
//! end names fewer rows than it could: then what it leaves out is not held good
//! ([`agent_keys::outlasts_its_key`]). What the key signs after its end was
//! shown nowhere, and counts for nothing.
//!
//! ANOTHER OWNER. What the agent kept is its owner's of that time (CC 6.1.5.3):
//! the owner whose binding the version names. Once another person owns the
//! agent, a place opens none of it, writes none of it again, gives nobody its
//! keys, and takes it out of its graph ([`of_another_owner`]). It withdraws
//! nothing: the former owner's nodes keep what they have. The same
//! person binding the agent anew is no other owner. ONE THING GOES WITH THE
//! AGENT: a record whose content is an amendment that counts in its profile
//! ([`agent_profile`]). It is written again under the new owner's binding.
//!
//! NEEDS FROM KERNEL. The Kernel concludes a content grant over a sealed
//! disclosure and at `self` for a person's devices. For an agent's own file it
//! has no rule, so these grants are admitted and no reading of persist's
//! concludes them. What is relied on here is less: the signed row commits the
//! sealed bytes, and only the version's own key opens them.

use super::agent_keys::{self, Reader};
use super::agent_profile;
use super::agent_record_notes::{
    AgentRecordNotes, Heard, NameKey, Note, Origin, Seen, StoreMark, Writer,
};
use super::authority::{self, Speaks};
use super::blobs::FILE_FAMILY;
use super::produce::{self, GrantAt, GrantAxis, GrantTo, Pen, SelfFile};
use super::rows::{self, Loaded};
use super::seats::AskError;
use super::{party, takedown, wait_error, withdrawals};
use crate::federation::at_rest_cascade as arc;
use crate::federation::blobs::BlobStorage;
use crate::federation::edition2::door::AdmittedRow;
use crate::federation::edition2::emit::{sorted_map, Draft};
use crate::federation::edition2::names::RowId;
use crate::federation::edition2::occurrence::OCCURRENCE_FAMILY;
use crate::federation::edition2::store::{ServedStatement, StatementCursor, MAX_PAGE};
use crate::federation::edition2::typed::OCCURRENCE_REVOCATION_PREFIX;
use crate::federation::types::attestation_type;
use crate::federation::{Error, FederationDirectory};
use crate::present::audience::registry_pattern;
use crate::present::{Key, PRow};
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::{identity_ref, Digest32};
use ciris_verify_core::namespace_match::family_id;
use sha2::{Digest as _, Sha256};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

/// The media type that says a file row is an agent's record.
pub const FORMAT: &str = "application/vnd.ciris.agent-record+cbor";

/// What sealing adds to the bytes: the envelope's magic, its nonce and tag.
const ENVELOPE_BYTES: usize = 36;

/// The most bytes one row carries of a record: its name, its content and how
/// far the writer had read it, as encoded.
#[allow(clippy::cast_possible_truncation)] // 16,384
pub const RECORD_BYTES_MAX: usize = produce::FILE_BYTES_IN_ROW_MAX as usize - ENVELOPE_BYTES;

/// The stores a reading of an agent's records goes over.
pub(crate) trait RecordStore: FederationDirectory + BlobStorage + AgentRecordNotes {}
impl<T: FederationDirectory + BlobStorage + AgentRecordNotes> RecordStore for T {}

fn read_failed(e: impl Into<AskError>) -> Error {
    wait_error::federation_error(e.into(), "ask:agent_records", "an agent's records")
}

fn failed(e: impl std::fmt::Display) -> Error {
    Error::Backend(format!("an agent's records: {e}"))
}

/// Why no record of an agent is written here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotReady {
    /// This node's key signs as no agent.
    NotAnAgent,
    /// Nobody owns the agent: a row at its `self` has no node to go to.
    NoOwner,
    /// No record of this node's key covers this moment: the agent has to renew
    /// it before anything the key signs counts.
    RecordEnded,
}

impl NotReady {
    /// A fixed word for it.
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::NotAnAgent => "not_an_agent",
            Self::NoOwner => "agent_without_owner",
            Self::RecordEnded => "key_record_ended",
        }
    }
}

// ---------------------------------------------------------------- the record

/// A record: its name and its content, both opaque here.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Record {
    /// The name every version of it is found by.
    pub(crate) name: String,
    /// The content.
    pub(crate) content: Vec<u8>,
}

impl std::fmt::Debug for Record {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Record({} bytes)", self.content.len())
    }
}

/// What a version says of its record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Says {
    /// Its name and its content.
    Is(Record),
    /// That the agent forgot it. The digest of its name ([`name_digest`]).
    Forgotten([u8; 32]),
}

/// What a version says of who wrote it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Source {
    /// The store it was written in.
    pub(crate) store: StoreMark,
    /// How far its writer had read the record, this version counted in.
    pub(crate) seen: Seen,
    /// Where the agent's records began, as far as its writer knew; `None` for a
    /// further place that had heard of none of them.
    pub(crate) origin: Option<Origin>,
}

impl Says {
    fn encode(&self, by: &Source) -> Vec<u8> {
        let text = |s: &str| Value::Text(s.to_owned());
        let mut m = vec![
            (text("store"), by.store.value()),
            (text("seen"), by.seen.value()),
        ];
        m.extend(by.origin.map(|o| (text("origin"), o.value())));
        match self {
            Self::Is(r) => {
                m.push((text("name"), text(&r.name)));
                m.push((text("content"), Value::Bytes(r.content.clone())));
            }
            Self::Forgotten(of) => m.push((text("forgotten"), Value::Bytes(of.to_vec()))),
        }
        cde::encode(&sorted_map(m))
    }

    fn decode(bytes: &[u8]) -> Option<(Self, Source)> {
        let v = cde::decode(bytes).ok()?;
        let by = Source {
            store: StoreMark::of_value(v.get_text("store")?)?,
            seen: Seen::of_value(v.get_text("seen")?)?,
            origin: match v.get_text("origin") {
                Some(o) => Some(Origin::of_value(o)?),
                None => None,
            },
        };
        let says = match v.get_text("forgotten") {
            Some(of) => Self::Forgotten(of.as_bytes()?.try_into().ok()?),
            None => Self::Is(Record {
                name: v.get_text("name").and_then(Value::as_text)?.to_owned(),
                content: v.get_text("content").and_then(Value::as_bytes)?.to_vec(),
            }),
        };
        Some((says, by))
    }
}

/// What the sealed bytes are bound to beside their key: a record of one agent
/// opens as no other's.
fn bound_to(agent: &str) -> Vec<u8> {
    format!("ciris:agent-record:v1 {agent}").into_bytes()
}

fn open(agent: &str, dek: &[u8; arc::DEK_LEN], sealed: &[u8]) -> Option<(Says, Source)> {
    let envelope = arc::AtRestEnvelope::from_bytes(sealed).ok()?;
    Says::decode(&arc::open(dek, &envelope, Some(&bound_to(agent))).ok()?)
}

fn member<'a>(p: &'a Value, name: &str) -> Option<&'a str> {
    p.get_text(name).and_then(Value::as_text)
}

fn states_a_record(family: &str, row_type: &str, payload: &Value) -> bool {
    row_type == attestation_type::SCORES
        && registry_pattern(family) == "file:{version}"
        && member(payload, "cohort_scope") == Some("self")
        && payload.get_text("body").and_then(|b| member(b, "format")) == Some(FORMAT)
}

/// Whether `row` is a version of an agent's record.
pub(crate) fn is_record(row: &PRow) -> bool {
    row.payload
        .as_ref()
        .is_some_and(|p| states_a_record(&row.family, &row.row_type, p))
}

/// The digest of a record's name: all that is left of it once the agent forgot
/// the record, and that only under the version's seal.
pub(crate) fn name_digest(agent: &str, name: &str) -> [u8; 32] {
    Sha256::digest(format!("ciris:agent-record-name:v1 {agent} {name}")).into()
}

/// What the versions of the record of this name are found by here: it tells
/// nothing of the name to a reader without this node's content master.
///
/// # Errors
/// The content master's read failures.
pub(crate) async fn name_key<S: RecordStore>(
    store: &S,
    digest: &[u8; 32],
) -> Result<NameKey, Error> {
    let master = store.load_or_init_content_master().await.map_err(failed)?;
    // Keyed inside and outside, as an HMAC is.
    let keyed = |m: &[u8]| {
        Sha256::new()
            .chain_update(master)
            .chain_update(m)
            .finalize()
    };
    Ok(keyed(&keyed(digest)).into())
}

/// The digest and the sealed bytes a record row carries.
fn sealed_in(payload: &Value) -> Option<([u8; 32], &[u8])> {
    let bytes = payload.get_text("body")?.get_text("bytes")?.as_bytes()?;
    Some((Sha256::digest(bytes).into(), bytes))
}

// ------------------------------------------------------------------- opening

/// A `key_grant:content:v1` statement of the agent's over a record: to a key of
/// its own, or to a device of its owner's (`sub` says whose key it is).
struct Grant {
    recipient: Key,
    /// The rows it cites: the record, and the row that states the recipient's
    /// content keys.
    cites: Vec<RowId>,
    address: [u8; 32],
    wrapped: String,
}

impl Grant {
    fn of(v: &AdmittedRow, agent: &Key) -> Option<Self> {
        let p = &v.payload;
        let of_content = member(p, "dimension")
            == Some(super::content_grants::CONTENT_GRANT_DIMENSION)
            && v.iss == *agent;
        if !of_content {
            return None;
        }
        Some(Self {
            recipient: member(p, "recipient_key")?.to_owned(),
            cites: v
                .names
                .iter()
                .filter(|n| n.role == CITES)
                .map(|n| n.row)
                .collect(),
            address: super::content_grants::content_sha(p)?,
            wrapped: String::from_utf8(p.get_text("wrapped_dek")?.as_bytes()?.to_vec()).ok()?,
        })
    }
}

const CITES: &str = "also:cites";

/// The held grants of the agent's that name the record `row`.
async fn grants_of<D>(dir: &D, agent: &Key, row: &RowId) -> Result<Vec<Grant>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = Vec::new();
    for id in rows::rows_naming_role(dir, row, CITES)
        .await
        .map_err(read_failed)?
    {
        for statement in dir.edition2_voices(&id).await? {
            if let Ok(v) = rows::decode_statement(&statement) {
                out.extend(Grant::of(&v, agent));
            }
        }
    }
    Ok(out)
}

/// Keep a version's key here, under this node's own content master.
pub(crate) async fn keep_key<S: RecordStore>(
    store: &S,
    address: &[u8; 32],
    dek: &[u8; arc::DEK_LEN],
) -> Result<(), Error> {
    let master = store.load_or_init_content_master().await.map_err(failed)?;
    let wrapped = arc::wrap_dek_for_persist(&master, dek).map_err(failed)?;
    store
        .replace_at_rest_grant(
            address,
            arc::PERSIST_SELF_RECIPIENT,
            arc::WRAP_ALGORITHM_CONTENT_MASTER,
            &wrapped,
            "self",
            None,
        )
        .await
        .map_err(failed)
}

/// The key of a version, where this node keeps it.
async fn kept_key<S: RecordStore>(
    store: &S,
    address: &[u8; 32],
) -> Result<Option<[u8; arc::DEK_LEN]>, Error> {
    let slot = store
        .get_at_rest_grant(address, arc::PERSIST_SELF_RECIPIENT)
        .await
        .map_err(failed)?;
    let Some((_, wrapped)) = slot.filter(|(alg, _)| alg == arc::WRAP_ALGORITHM_CONTENT_MASTER)
    else {
        return Ok(None);
    };
    let master = store.load_or_init_content_master().await.map_err(failed)?;
    Ok(arc::unwrap_dek_for_persist(&master, &wrapped).ok())
}

/// Whether a key a grant gives is kept on this node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Keep {
    /// In a place of the agent's.
    Yes,
    /// On a device of its owner's: it opens each version anew, so nothing is
    /// left there of what the agent forgets.
    No,
}

/// What a held version says: opened with the key kept here, else with one a
/// grant gives this node, which is then kept (`keep`). `None` where neither
/// opens it (yet).
async fn opened<S: RecordStore>(
    store: &S,
    agent: &Key,
    row: &PRow,
    keep: Keep,
) -> Result<Option<(Says, Source)>, Error> {
    let Some((address, sealed)) = row.payload.as_ref().and_then(sealed_in) else {
        return Ok(None);
    };
    if let Some(dek) = kept_key(store, &address).await? {
        if let Some(says) = open(agent, &dek, sealed) {
            return Ok(Some(says));
        }
    }
    let grants = grants_of(store, agent, &row.id).await?;
    if grants.is_empty() {
        return Ok(None);
    }
    let private = store
        .load_content_kem_private_halves()
        .await
        .map_err(failed)?;
    for g in grants.iter().filter(|g| g.address == address) {
        // A wrap made to another key does not unwrap here.
        let Ok(dek) = arc::unwrap_dek_v2_json(&private, &g.wrapped) else {
            continue;
        };
        if let Some(says) = open(agent, &dek, sealed) {
            if keep == Keep::Yes {
                keep_key(store, &address, &dek).await?;
            }
            return Ok(Some(says));
        }
    }
    Ok(None)
}

/// What came of reading one row as a version of a record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Learned {
    /// A version of the record found by this key, and the record's name where
    /// the version says it.
    Of(NameKey, Option<String>),
    /// A version this node has no key for yet.
    Sealed,
    /// No version of this agent's records, or not held.
    Other,
}

/// **Open the held row `id` and note which record it is a version of.** A row
/// noted before is not opened again.
///
/// # Errors
/// Read and write failures.
pub(crate) async fn learn<S: RecordStore>(
    store: &S,
    agent: &Key,
    id: &RowId,
) -> Result<Learned, Error> {
    if let Some(n) = store.agent_record_noted(id).await? {
        return Ok(Learned::Of(n.name_key, n.name));
    }
    let Loaded::Row(row) = rows::load_row(store, id).await.map_err(read_failed)? else {
        return Ok(Learned::Other);
    };
    if !is_record(&row) || row.author.as_ref() != Some(agent) {
        return Ok(Learned::Other);
    }
    if is_of_another_owner(store, agent, &row).await? && !is_profile(store, agent, &row).await? {
        return Ok(Learned::Other);
    }
    let Some((says, source)) = opened(store, agent, &row, Keep::Yes).await? else {
        return Ok(Learned::Sealed);
    };
    let by = Writer {
        key: row.signer.clone(),
        store: source.store,
    };
    // One that does not count itself in is no version.
    if source.seen.of(&by) == 0 {
        return Ok(Learned::Other);
    }
    let (digest, name) = match says {
        Says::Is(r) => (name_digest(agent, &r.name), Some(r.name)),
        Says::Forgotten(digest) => (digest, None),
    };
    let note = Note {
        row: *id,
        name_key: name_key(store, &digest).await?,
        name,
        by,
        seen: source.seen,
        origin: source.origin,
    };
    store.agent_record_note(agent, &note).await?;
    Ok(Learned::Of(note.name_key, note.name))
}

/// Whether the version `row` was written while somebody else owned the agent
/// than does now (CC 6.1.5.3): the agent's memory of that time is theirs.
async fn is_of_another_owner<D>(store: &D, agent: &Key, row: &PRow) -> Result<bool, Error>
where
    D: FederationDirectory + ?Sized,
{
    let Some(under) = head_of(row) else {
        return Ok(false);
    };
    agent_keys::is_of_another_owner(store, agent, &under)
        .await
        .map_err(read_failed)
}

/// Whether what the version `row` says of its record is an amendment that counts
/// in the agent's profile ([`agent_profile`]): that goes with the agent to a
/// later owner. The record is kept with exactly the amendment's bytes.
async fn is_profile<S: RecordStore>(store: &S, agent: &Key, row: &PRow) -> Result<bool, Error> {
    let amendments = agent_profile::amendments_of(store, agent)
        .await
        .map_err(read_failed)?;
    if amendments.is_empty() {
        return Ok(false);
    }
    Ok(match opened(store, agent, row, Keep::No).await? {
        Some((Says::Is(r), _)) => {
            let digest: [u8; 32] = Sha256::digest(&r.content).into();
            amendments.contains(&digest)
        }
        _ => false,
    })
}

/// **Whether the held row `id` is of what an agent kept under another owner** than
/// it has now: a version of a record, or a grant of one's key. Such a row goes
/// to nobody from here: at the agent's `self` it would go to the nodes of the
/// owner of today, and tell them how much there was, and from when.
///
/// # Errors
/// A wait where that cannot be told yet; read failures.
pub(crate) async fn is_another_owners_row<D>(dir: &D, id: &RowId) -> Result<bool, Error>
where
    D: FederationDirectory + ?Sized,
{
    let load = async |id: &RowId| -> Result<Option<Box<PRow>>, Error> {
        Ok(match rows::load_row(dir, id).await.map_err(read_failed)? {
            Loaded::Row(row) => Some(row),
            _ => None,
        })
    };
    let Some(row) = load(id).await? else {
        return Ok(false);
    };
    let Some(agent) = row.author.clone() else {
        return Ok(false);
    };
    if is_record(&row) {
        return is_of_another_owner(dir, &agent, &row).await;
    }
    let gives_a_key = row.payload.as_ref().is_some_and(|p| {
        member(p, "dimension") == Some(super::content_grants::CONTENT_GRANT_DIMENSION)
    });
    if !gives_a_key || !agent_keys::is_agent(dir, &agent).await? {
        return Ok(false);
    }
    for cited in row.refs.iter().filter(|n| n.role == CITES) {
        if let Some(of) = load(&cited.row).await?.filter(|r| is_record(r)) {
            return is_of_another_owner(dir, &agent, &of).await;
        }
    }
    Ok(false)
}

/// **Those of `notes` that were written while somebody else owned the agent**
/// than does now, but for the amendments of its profile. One whose row is not held any more is not among them: what is
/// left of it goes with its withdrawal ([`settle`]).
///
/// # Errors
/// A wait where that cannot be told yet; read failures.
pub(crate) async fn of_another_owner<S: RecordStore>(
    store: &S,
    agent: &Key,
    notes: Vec<Note>,
) -> Result<Vec<Note>, Error> {
    let mut told: BTreeMap<Option<RowId>, bool> = BTreeMap::new();
    let mut out = Vec::new();
    for n in notes {
        let Loaded::Row(row) = rows::load_row(store, &n.row).await.map_err(read_failed)? else {
            continue;
        };
        let under = head_of(&row);
        let theirs = match told.get(&under) {
            Some(t) => *t,
            None => {
                let t = is_of_another_owner(store, agent, &row).await?;
                told.insert(under, t);
                t
            }
        };
        if theirs && !is_profile(store, agent, &row).await? {
            out.push(n);
        }
    }
    Ok(out)
}

// --------------------------------------------------- which version counts

/// What the versions of a record held here come to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Standing {
    /// There is no such record here, or the version that counts is still to
    /// come: whatever this place showed of it stays.
    #[default]
    Unknown,
    /// [`Versions::heads`] say what it is.
    Counts,
    /// The agent forgot it.
    Forgotten,
    /// Nothing that was written of it is held good: an end of the key that
    /// wrote it leaves it out, or another than the agent took it away.
    Void,
}

impl Standing {
    /// The word for it.
    #[must_use]
    pub fn token(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Counts => "counts",
            Self::Forgotten => "forgotten",
            Self::Void => "void",
        }
    }
}

/// A version that counts, opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    /// The row.
    pub row: RowId,
    /// The key that signed it: the place that wrote it.
    pub signer: Key,
    /// When it was written, POSIX ms.
    pub asserted_at_ms: i64,
    /// The record's content.
    pub content: Vec<u8>,
    /// Where the agent's records began, as far as that place knew.
    pub(crate) origin: Option<Origin>,
    /// The owner's binding of the agent it was written under.
    under: Option<RowId>,
}

impl Version {
    /// Whether it was written by a home that took itself for a new agent, where
    /// the agent's records began at `origin`.
    pub(crate) fn knew_nothing(&self, origin: Option<Origin>) -> bool {
        self.origin.is_some() && self.origin != origin
    }
}

/// A version by which the agent forgot the record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Forgetting {
    /// The row.
    pub row: RowId,
    /// When it was written, POSIX ms.
    pub asserted_at_ms: i64,
    /// The digest of the record's name.
    of: [u8; 32],
    /// As [`Version`]'s.
    under: Option<RowId>,
}

/// A held version another one replaced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Replaced {
    /// The row.
    pub row: RowId,
    /// The key of the place that replaced it first.
    pub by: Key,
    /// When that was, POSIX ms.
    pub at_ms: u64,
}

/// A version that is withdrawn or dropped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gone {
    /// The row.
    pub row: RowId,
    /// The address of its bytes.
    address: Option<[u8; 32]>,
    /// Whether the row is still held, withdrawn.
    held: bool,
    /// Whether another version tells what became of the record.
    told: bool,
}

/// What this node knows of the record of one name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Versions {
    /// What they come to.
    pub standing: Standing,
    /// The versions that count, by row id. Several where two places wrote
    /// without knowing of each other: the next write has read them all.
    pub heads: Vec<Version>,
    /// The versions by which the agent forgot the record; what counts of it
    /// now was written after them.
    pub forgettings: Vec<Forgetting>,
    /// Those of `heads` and `forgettings` no other place would go by: their key
    /// does not speak for the agent any more, and they count because this place
    /// went by them before (see the module); or the binding they name has ended
    /// and its owner has bound the agent anew.
    pub only_here: Vec<RowId>,
    /// The held versions another replaced.
    pub replaced: Vec<Replaced>,
    /// The held versions the agent forgot, by a place that had read them and
    /// withdraws them.
    pub forgotten: Vec<RowId>,
    /// The held versions written without knowing that the agent had forgotten
    /// the record. Whoever holds one withdraws it.
    pub overtaken: Vec<RowId>,
    /// The held versions signed by a key that did not speak for the agent
    /// (after its end). They count for nothing.
    pub unheeded: Vec<RowId>,
    /// The versions that are gone.
    pub gone: Vec<Gone>,
    /// The versions nothing can be said of yet.
    pub waiting: Vec<RowId>,
    /// Whether another hand than the agent's took the record away, its owner's.
    pub(crate) taken_away: bool,
    /// The record's name, where a version noted here says it.
    pub(crate) name: Option<String>,
    /// How far this place has read the record.
    pub(crate) seen: Seen,
}

impl Versions {
    /// The versions that count.
    #[must_use]
    pub fn head_ids(&self) -> Vec<RowId> {
        self.heads.iter().map(|v| v.row).collect()
    }

    /// Where the agent's records began, as far as the versions that count say.
    pub(crate) fn origin(&self) -> Option<Origin> {
        self.heads.iter().filter_map(|v| v.origin).min()
    }

    /// The versions a place goes by: those that count, or the forgettings.
    pub(crate) fn gone_by(&self) -> Vec<RowId> {
        if self.standing == Standing::Forgotten {
            return self.forgettings.iter().map(|f| f.row).collect();
        }
        self.head_ids()
    }

    /// What a version says that forgets the record again.
    pub(crate) fn forgetting(&self) -> Option<Says> {
        self.forgettings.first().map(|f| Says::Forgotten(f.of))
    }

    /// When the agent last forgot the record, POSIX ms.
    pub(crate) fn forgotten_at_ms(&self) -> Option<i64> {
        self.forgettings.iter().map(|f| f.asserted_at_ms).max()
    }

    /// Every version whose content is still held, those that count last.
    #[must_use]
    pub fn held(&self) -> Vec<RowId> {
        let mut out: Vec<RowId> = self.replaced.iter().map(|r| r.row).collect();
        out.extend(&self.forgotten);
        out.extend(&self.overtaken);
        out.extend(&self.unheeded);
        out.extend(&self.waiting);
        out.extend(self.head_ids());
        out
    }

    /// Whether the agent has to say that it forgets the record: something was
    /// written of it, and not all of that is forgotten.
    pub(crate) fn is_to_forget(&self) -> bool {
        let written = self.seen != Seen::default();
        !self.waiting.is_empty() || (written && self.standing != Standing::Forgotten)
    }

    /// The held versions a withdrawal is missing of. Of those it had read the
    /// place that forgot them signs it, and any other only when it looks at
    /// everything (`full`), in case that one is gone.
    pub(crate) fn left_over(&self, full: bool) -> Vec<RowId> {
        let mut out = self.overtaken.clone();
        if full {
            out.extend(&self.forgotten);
        }
        if self.standing == Standing::Void {
            out.extend(self.replaced.iter().map(|r| r.row));
        }
        out
    }

    /// The replaced versions the place with the key `by` clears at `now_ms`,
    /// the longest replaced first: those it replaced [`CLEARED_AFTER_MS`] ago,
    /// or sooner where more than [`KEPT_REPLACED`] are held, and those another
    /// place replaced twice as long ago and has not cleared.
    pub(crate) fn to_clear(&self, by: &Key, now_ms: u64) -> Vec<RowId> {
        let mut replaced: Vec<&Replaced> = self.replaced.iter().collect();
        replaced.sort_by_key(|r| (r.at_ms, r.row));
        let too_many = replaced.len().saturating_sub(KEPT_REPLACED);
        let due = |(i, r): &(usize, &Replaced)| {
            let since = now_ms.saturating_sub(r.at_ms);
            let mine = r.by == *by && (*i < too_many || since > CLEARED_AFTER_MS);
            mine || since > 2 * CLEARED_AFTER_MS
        };
        let due = replaced.into_iter().enumerate().filter(due);
        due.map(|(_, r)| r.row).collect()
    }
}

/// How long a replaced version is kept. It is what the record goes back to
/// where an end of the key that replaced it does not hold that good.
const CLEARED_AFTER_MS: u64 = 24 * 60 * 60 * 1000;
/// The most replaced versions of a record that are kept that long.
const KEPT_REPLACED: usize = 32;

/// The row `row` names as its `refs.head`.
fn head_of(row: &PRow) -> Option<RowId> {
    let head = row.refs.iter().find(|n| n.role == "head");
    head.map(|n| n.row)
}

/// What became of a version this node has opened.
enum Fate {
    /// Held, and not withdrawn.
    Held(Box<PRow>),
    /// Withdrawn or dropped.
    Gone {
        /// What is left of the row.
        row: Option<Box<PRow>>,
        /// Whether that is all of it.
        held: bool,
        /// Whether the agent itself withdrew it.
        by_agent: bool,
    },
    /// It cannot be told yet.
    Waits,
}

async fn fate_of<S: RecordStore>(store: &S, agent: &Key, id: &RowId) -> Result<Fate, Error> {
    let loaded = rows::load_row(store, id).await.map_err(read_failed)?;
    if !matches!(loaded, Loaded::Row(_) | Loaded::Absent) {
        return Ok(Fate::Waits);
    }
    let ws = withdrawals::withdrawals_naming(store, id)
        .await
        .map_err(read_failed)?;
    let by_agent = ws.iter().any(|w| w.author.as_ref() == Some(agent));
    let Loaded::Row(row) = loaded else {
        // Opened once and not held: dropped.
        let left = takedown::stub_row(store, id).await.map_err(failed)?;
        return Ok(Fate::Gone {
            row: left.map(Box::new),
            held: false,
            by_agent,
        });
    };
    let read = withdrawals::withdrawn_over(store, &row, &ws)
        .await
        .map_err(read_failed)?;
    Ok(match read {
        Ok(None) => Fate::Held(row),
        Ok(Some(_)) => Fate::Gone {
            row: Some(row),
            held: true,
            by_agent,
        },
        Err(_) => Fate::Waits,
    })
}

/// Whether a version counts, by the key that signed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Voice {
    /// The key speaks for the agent.
    Speaks,
    /// It does not any more, and the version counts here all the same (see the
    /// module).
    OnlyHere,
    /// It does not.
    Not,
    /// That cannot be told yet.
    Waits,
}

impl Voice {
    /// By what the key's standing says of it (`speaks`), where this place went
    /// by the version before (`went_by_it`) or not. `None` where it did, and the
    /// key's end decides.
    fn of(speaks: &Speaks, agent: &Key, went_by_it: bool) -> Option<Self> {
        Some(match speaks {
            Speaks::Yes { party } if party == agent => Self::Speaks,
            // What this place went by it goes by until it is told otherwise.
            Speaks::NotYet { .. } if went_by_it => Self::Speaks,
            Speaks::NotYet { .. } => Self::Waits,
            Speaks::No if went_by_it => return None,
            Speaks::Yes { .. } | Speaks::No => Self::Not,
        })
    }
}

async fn voice_of<S: RecordStore>(
    store: &S,
    agent: &Key,
    row: &PRow,
    shown: &[RowId],
) -> Result<Voice, Error> {
    let speaks = authority::speaks_for(store, row, &row.signer, agent, &[], None)
        .await
        .map_err(read_failed)?;
    if let Some(voice) = Voice::of(&speaks, agent, shown.contains(&row.id)) {
        return Ok(voice);
    }
    let on = agent_keys::outlasts_its_key(store, row, &row.signer, agent)
        .await
        .map_err(read_failed)?;
    Ok(if on { Voice::OnlyHere } else { Voice::Not })
}

/// **The record of `agent` found by `key`, as held here** (see the module).
/// Read over the versions this node has opened ([`learn`]). `shown` are the
/// versions this place has gone by until now.
///
/// # Errors
/// Read failures.
pub(crate) async fn read<S: RecordStore>(
    store: &S,
    agent: &Key,
    key: &NameKey,
    shown: &[RowId],
) -> Result<Versions, Error> {
    let notes = store.agent_record_versions(agent, key).await?;
    read_over(store, agent, notes, shown, Keep::Yes).await
}

/// [`read`] over the versions `notes` of one record.
async fn read_over<S: RecordStore>(
    store: &S,
    agent: &Key,
    mut notes: Vec<Note>,
    shown: &[RowId],
    keep: Keep,
) -> Result<Versions, Error> {
    let mut out = Versions::default();
    // No version had read one that comes before it here.
    notes.sort_by_key(|n| Reverse((n.seen.total(), n.row)));
    let (forgettings, versions): (Vec<&Note>, Vec<&Note>) =
        notes.iter().partition(|n| n.name.is_none());
    out.name = versions.first().and_then(|n| n.name.clone());
    // Of the forgettings that count, those not said again since.
    let mut last: Vec<&Note> = Vec::new();
    let mut unheeded: Vec<&Note> = Vec::new();
    for note in forgettings {
        if last.iter().any(|f| f.had_read(note)) {
            continue;
        }
        let row = match fate_of(store, agent, &note.row).await? {
            Fate::Held(row) => row,
            Fate::Gone { row, held, .. } => {
                out.gone.push(Gone {
                    row: note.row,
                    address: row.as_deref().and_then(address_stated),
                    held,
                    told: true,
                });
                continue;
            }
            Fate::Waits => {
                out.waiting.push(note.row);
                continue;
            }
        };
        let voice = voice_of(store, agent, &row, shown).await?;
        if voice == Voice::Not {
            out.unheeded.push(note.row);
            unheeded.push(note);
            out.seen.join(&note.seen);
            continue;
        }
        let says = match voice {
            Voice::Waits => None,
            _ => opened(store, agent, &row, keep).await?,
        };
        let Some((Says::Forgotten(of), _)) = says else {
            out.waiting.push(note.row);
            continue;
        };
        out.forgettings.push(Forgetting {
            row: note.row,
            asserted_at_ms: row.asserted_at_ms,
            of,
            under: head_of(&row),
        });
        if voice == Voice::OnlyHere {
            out.only_here.push(note.row);
        }
        out.seen.join(&note.seen);
        last.push(note);
    }
    // The versions written since then that count, or did.
    let mut since: Vec<&Note> = Vec::new();
    let (mut taken_away, mut missing) = (false, false);
    for note in versions {
        let forgotten = last.iter().copied().find(|f| !note.had_read(f));
        let replaced = since
            .iter()
            .copied()
            .filter(|s| s.had_read(note))
            .min_by_key(|s| (s.number(), s.row));
        let told = forgotten.is_some() || replaced.is_some();
        let row = match fate_of(store, agent, &note.row).await? {
            Fate::Held(row) => row,
            Fate::Gone {
                row,
                held,
                by_agent,
            } => {
                out.seen.join(&note.seen);
                out.gone.push(Gone {
                    row: note.row,
                    address: row.as_deref().and_then(address_stated),
                    held,
                    told,
                });
                if told {
                    continue;
                }
                if by_agent {
                    // Cleared: another version replaced it. Where this node
                    // has that one, it is held good no more.
                    missing |= !unheeded.iter().any(|u| u.had_read(note));
                } else {
                    let counted = match &row {
                        Some(row) => voice_of(store, agent, row, shown).await? != Voice::Not,
                        None => true,
                    };
                    if !counted {
                        continue;
                    }
                    taken_away = true;
                }
                since.push(note);
                continue;
            }
            Fate::Waits => {
                out.waiting.push(note.row);
                continue;
            }
        };
        if let Some(f) = forgotten {
            if f.had_read(note) {
                out.forgotten.push(note.row);
            } else {
                out.overtaken.push(note.row);
            }
            out.seen.join(&note.seen);
            continue;
        }
        if let Some(by) = replaced {
            out.replaced.push(Replaced {
                row: note.row,
                by: by.by.key.clone(),
                at_ms: by.number(),
            });
            out.seen.join(&note.seen);
            since.push(note);
            continue;
        }
        let voice = voice_of(store, agent, &row, shown).await?;
        if voice == Voice::Not {
            out.unheeded.push(note.row);
            unheeded.push(note);
            out.seen.join(&note.seen);
            continue;
        }
        let says = match voice {
            Voice::Waits => None,
            _ => opened(store, agent, &row, keep).await?,
        };
        let Some((Says::Is(record), _)) = says else {
            out.waiting.push(note.row);
            continue;
        };
        out.heads.push(Version {
            row: note.row,
            signer: row.signer.clone(),
            asserted_at_ms: row.asserted_at_ms,
            content: record.content,
            origin: note.origin,
            under: head_of(&row),
        });
        if voice == Voice::OnlyHere {
            out.only_here.push(note.row);
        }
        out.seen.join(&note.seen);
        since.push(note);
    }
    out.heads.sort_by_key(|v| v.row);
    out.forgettings.sort_by_key(|f| f.row);
    let disowned = !missing && out.waiting.is_empty() && !out.unheeded.is_empty();
    out.standing = if !out.heads.is_empty() {
        Standing::Counts
    } else if since.is_empty() && !last.is_empty() {
        Standing::Forgotten
    } else if taken_away || disowned {
        Standing::Void
    } else {
        Standing::Unknown
    };
    out.taken_away = taken_away && out.standing == Standing::Void;
    Ok(out)
}

/// The address of the bytes a record row carried, as its kept set states it.
fn address_stated(row: &PRow) -> Option<[u8; 32]> {
    let digest = member(row.payload.as_ref()?.get_text("body")?, "digest")?;
    <[u8; 32]>::try_from(hex::decode(digest.strip_prefix("sha256:")?).ok()?).ok()
}

/// The address of the bytes the held version `id` carries, or carried.
///
/// # Errors
/// Read failures.
pub(crate) async fn address_of<S: RecordStore>(
    store: &S,
    id: &RowId,
) -> Result<Option<[u8; 32]>, Error> {
    let Loaded::Row(row) = rows::load_row(store, id).await.map_err(read_failed)? else {
        return Ok(None);
    };
    let carried = row.payload.as_ref().and_then(sealed_in).map(|(at, _)| at);
    Ok(carried.or_else(|| address_stated(&row)))
}

/// **What is left here of the dropped versions in `versions` goes**: the key of
/// each, and its name. One that is all this node knows of what it shows stays
/// until another version tells what became of the record; with
/// `nothing_shown`, where nothing on this node is found by the name any more
/// (the agent's graph), all go.
///
/// # Errors
/// Write failures.
pub(crate) async fn settle<S: RecordStore>(
    store: &S,
    versions: &Versions,
    nothing_shown: bool,
) -> Result<(), Error> {
    let goes = |g: &&Gone| !g.held && (g.told || nothing_shown);
    for g in versions.gone.iter().filter(goes) {
        store.agent_record_gone(&g.row, g.address.as_ref()).await?;
    }
    Ok(())
}

// ------------------------------------------------------- the owner's reading

/// What a device of an agent's owner reads of its records.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OwnersRecords {
    /// The records it can open a version of, by name.
    pub records: Vec<(String, Versions)>,
    /// Versions held that it has no key for yet: the agent gives it with its
    /// next sync, or the row that gives it is still on its way.
    pub sealed: u64,
}

/// **The records of `agent` for `person`, its owner**, over the rows this
/// device holds. Those written under a binding of `person`'s, also where the
/// agent has another owner since. Nothing is kept of the reading. With `only`,
/// the record of that name alone.
///
/// # Errors
/// A wait where it cannot be told yet whose a row is; read failures.
pub(crate) async fn owners_records<S: RecordStore>(
    store: &S,
    agent: &Key,
    person: &Key,
    only: Option<&str>,
) -> Result<OwnersRecords, Error> {
    let held = rows::rows_about_in_family(store, FILE_FAMILY, agent)
        .await
        .map_err(read_failed)?;
    let mut theirs: BTreeMap<RowId, bool> = BTreeMap::new();
    let mut out = OwnersRecords::default();
    let mut records: BTreeMap<NameKey, Vec<Note>> = BTreeMap::new();
    for id in held {
        let Loaded::Row(row) = rows::load_row(store, &id).await.map_err(read_failed)? else {
            continue;
        };
        if !is_record(&row) || row.author.as_ref() != Some(agent) {
            continue;
        }
        let Some(under) = head_of(&row) else {
            continue;
        };
        let is_theirs = match theirs.get(&under) {
            Some(t) => *t,
            None => {
                let t = agent_keys::is_binding_of(store, agent, &under, person)
                    .await
                    .map_err(read_failed)?;
                theirs.insert(under, t);
                t
            }
        };
        if !is_theirs {
            continue;
        }
        let Some((says, source)) = opened(store, agent, &row, Keep::No).await? else {
            out.sealed += 1;
            continue;
        };
        let (digest, name) = match says {
            Says::Is(r) => (name_digest(agent, &r.name), Some(r.name)),
            Says::Forgotten(digest) => (digest, None),
        };
        let note = Note {
            row: id,
            name_key: digest,
            name,
            by: Writer {
                key: row.signer.clone(),
                store: source.store,
            },
            seen: source.seen,
            origin: source.origin,
        };
        if note.number() > 0 {
            records.entry(digest).or_default().push(note);
        }
    }
    if let Some(name) = only {
        let of = name_digest(agent, name);
        records.retain(|digest, _| *digest == of);
    }
    for notes in records.into_values() {
        let Some(name) = notes.iter().find_map(|n| n.name.clone()) else {
            continue;
        };
        let versions = read_over(store, agent, notes, &[], Keep::No).await?;
        out.records.push((name, versions));
    }
    out.records.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// The withdrawals by which `pen`, a key of the owner's, takes away the held
/// versions `of` (CC 2.4.1.1 rule 5): each names the binding its target was
/// written under.
///
/// # Errors
/// Read failures; what the drafting refuses.
pub(crate) async fn owners_withdrawals<S: RecordStore>(
    store: &S,
    pen: &Pen,
    of: &Versions,
    now_ms: u64,
) -> Result<Vec<Draft>, Error> {
    let cites = party::seating_cites(store, pen)
        .await
        .map_err(read_failed)?;
    let cites: Vec<Digest32> = cites.iter().map(|r| r.0).collect();
    let mut out = Vec::new();
    for id in of.held() {
        let Loaded::Row(row) = rows::load_row(store, &id).await.map_err(read_failed)? else {
            continue;
        };
        let Some(statement) = store.edition2_voices(&id).await?.into_iter().next() else {
            continue;
        };
        let head = head_of(&row).map(|h| h.0);
        out.push(produce::claim_withdraw_voiced(
            pen,
            &statement,
            head.as_ref(),
            None,
            &cites,
            now_ms,
        )?);
    }
    Ok(out)
}

// ------------------------------------------------------------------- writing

/// Who signs a record here: the agent, by the key of this place.
#[derive(Clone, Debug)]
pub(crate) struct Hand {
    pub(crate) pen: Pen,
    /// The signing key, in this store.
    pub(crate) writer: Writer,
    /// The owner's live bindings of the agent. A row names the first.
    bindings: Vec<RowId>,
    /// What seats the signing key where it is a further one.
    cites: Vec<RowId>,
    /// Where the agent's records began, as far as this node knows.
    heard: Option<Heard>,
    /// Since when this store is a place of an agent that was there before it, by
    /// this node's own clock (µs): for a further key since it first held a row
    /// that adds the key and that no eviction came after, and for the agent's
    /// first key since it heard of the agent's records. `None` in the store
    /// where these began.
    joined_us: Option<i64>,
}

/// The mark of this store.
async fn mark_of<S: RecordStore>(store: &S) -> Result<StoreMark, Error> {
    let kem = store.load_or_init_content_kem_identity();
    let kem = kem.await.map_err(failed)?;
    Ok(StoreMark::of(
        &kem.x25519_pubkey_b64,
        &kem.ml_kem_768_pubkey_b64,
    ))
}

/// **Whether `agent` is at work in this store**: one of its keys lives here,
/// which is its first or one its owner has not taken out. Not so on a device
/// that was a place of the agent's once and is one no more.
///
/// # Errors
/// A wait where it cannot be told yet; read failures.
pub(crate) async fn is_at_work<S: RecordStore>(
    store: &S,
    agent: &Key,
    now_ms: u64,
) -> Result<bool, Error> {
    let here = mark_of(store).await?;
    for w in store.agent_record_writers(agent).await? {
        if w.store != here {
            continue;
        }
        let of = agent_keys::agent_of_key(store, &w.key, now_ms).await;
        let of = of.map_err(read_failed)?.map(|(agent, _)| agent);
        if w.key == *agent || of.as_ref() == Some(agent) {
            return Ok(true);
        }
    }
    // One that wrote nothing here yet has its content keys from here.
    let keys = agent_keys::content_keys_of_agent(store, agent, now_ms).await;
    let keys = keys.map_err(read_failed)?.keys;
    Ok(keys.iter().any(|k| k.store() == here))
}

/// For how long a place that heard of the agent's records may still lack some,
/// ms: as long as the others wait for the place that wrote them to give it the
/// keys.
pub(crate) const NEW_FOR_MS: u64 = 15 * 60 * 1000;

/// What a place can lack of the agent's records, beside what others write just
/// now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Lacks {
    /// It has heard of none.
    Everything,
    /// It has heard of them only just now ([`NEW_FOR_MS`]).
    Some,
    Nothing,
}

/// A version to sign: its draft, the key and address of its bytes, and what it
/// says of its writer.
pub(crate) struct NewVersion {
    pub(crate) draft: Draft,
    pub(crate) address: [u8; 32],
    pub(crate) dek: [u8; arc::DEK_LEN],
    pub(crate) by: Source,
}

impl Hand {
    /// The hand `pen` is, or why it writes no records.
    ///
    /// # Errors
    /// A wait where the agent's owner or the key's place cannot be told yet;
    /// read failures.
    pub(crate) async fn of<S: RecordStore>(
        dir: &S,
        pen: Pen,
        now_ms: u64,
    ) -> Result<Result<Self, NotReady>, Error> {
        if !agent_keys::is_agent(dir, &pen.iss)
            .await
            .map_err(read_failed)?
        {
            return Ok(Err(NotReady::NotAnAgent));
        }
        let bindings = agent_keys::bindings_of(dir, &pen.iss)
            .await
            .map_err(read_failed)?;
        if bindings.is_empty() {
            return Ok(Err(NotReady::NoOwner));
        }
        let key = identity_ref(&pen.kid);
        if !agent_keys::has_record_at(dir, &key, now_ms)
            .await
            .map_err(read_failed)?
        {
            return Ok(Err(NotReady::RecordEnded));
        }
        let store = mark_of(dir).await?;
        let cites = party::seating_cites(dir, &pen).await.map_err(read_failed)?;
        let heard = dir.agent_record_origin(&pen.iss).await?;
        let began_here = heard.is_some_and(|h| h.origin.store == store);
        let mut joined_us = None;
        if !began_here && cites.is_empty() {
            joined_us = heard.map(|h| h.at_us);
        } else if !began_here {
            let added = agent_keys::added_by(dir, &pen.iss, &key).await;
            for row in added.map_err(read_failed)? {
                let held = dir.edition2_first_held_us(&row).await?;
                joined_us = joined_us.into_iter().chain(held).min();
            }
        }
        Ok(Ok(Self {
            writer: Writer { key, store },
            bindings,
            cites,
            heard,
            joined_us,
            pen,
        }))
    }

    /// Whether what this node wrote at `at_us`, by its own clock, is from
    /// before it was a place of the agent's.
    pub(crate) fn is_from_before(&self, at_us: i64) -> bool {
        self.joined_us.is_some_and(|joined| at_us < joined)
    }

    /// What this place can still lack of the agent's records at `now_ms`. The
    /// home of the agent's first key takes itself for the agent until it hears
    /// of another.
    pub(crate) fn lacks(&self, now_ms: u64) -> Lacks {
        match &self.heard {
            None if self.is_first() => Lacks::Nothing,
            None => Lacks::Everything,
            Some(h) if h.origin.store == self.writer.store => Lacks::Nothing,
            Some(h) => {
                // One that was added again may have heard of them long ago.
                let since_us = h.at_us.max(self.joined_us.unwrap_or(h.at_us));
                let since_ms = u64::try_from(since_us / 1000).unwrap_or(0);
                if now_ms.saturating_sub(since_ms) < NEW_FOR_MS {
                    Lacks::Some
                } else {
                    Lacks::Nothing
                }
            }
        }
    }

    /// Where the agent's records began, for a version over `over` to say:
    /// what this place heard, or `over` says. Else the home of the agent's first
    /// key begins them with it.
    async fn origin_over<S: RecordStore>(
        &self,
        store: &S,
        over: &Versions,
        now_ms: u64,
    ) -> Result<Option<Origin>, Error> {
        let heard = self.heard.map(|h| h.origin);
        let known = heard.into_iter().chain(over.origin()).min();
        if known.is_some() || !self.is_first() {
            return Ok(known);
        }
        let here = Origin {
            since_ms: now_ms,
            store: self.writer.store,
        };
        self.hear(store, here, now_ms).await?;
        Ok(Some(here))
    }

    /// This place has read that the agent's records began at `origin`: noted
    /// where that is earlier than what it knew.
    ///
    /// # Errors
    /// Read and write failures.
    pub(crate) async fn hear<S: RecordStore>(
        &self,
        store: &S,
        origin: Origin,
        now_ms: u64,
    ) -> Result<(), Error> {
        let known = store.agent_record_origin(self.agent()).await?;
        if known.is_some_and(|h| h.origin <= origin) {
            return Ok(());
        }
        let heard = Heard {
            origin,
            at_us: i64::try_from(now_ms).unwrap_or(0).saturating_mul(1000),
        };
        store.set_agent_record_origin(self.agent(), &heard).await
    }

    /// The agent.
    pub(crate) fn agent(&self) -> &Key {
        &self.pen.iss
    }

    /// Whether it writes with the agent's own first key.
    pub(crate) fn is_first(&self) -> bool {
        self.writer.key == self.pen.iss
    }

    /// Add to [`Versions::only_here`] the versions that stand under a binding
    /// that has ended.
    ///
    /// # Errors
    /// Read failures.
    pub(crate) async fn note_what_stays<D>(
        &self,
        dir: &D,
        versions: &mut Versions,
    ) -> Result<(), Error>
    where
        D: FederationDirectory + ?Sized,
    {
        let heads = versions.heads.iter().map(|v| (v.row, v.under));
        let forgettings = versions.forgettings.iter().map(|f| (f.row, f.under));
        let not_live = |(row, under): (RowId, Option<RowId>)| {
            let ended = under.filter(|b| !self.bindings.contains(b))?;
            Some((row, ended))
        };
        let under: Vec<(RowId, RowId)> = heads.chain(forgettings).filter_map(not_live).collect();
        if under.is_empty() {
            return Ok(());
        }
        // One that is not held may be newer than those that are.
        let ids: Vec<RowId> = under.iter().map(|(_, b)| *b).collect();
        let ended = rows::heads(dir, &ids).await.map_err(read_failed)?;
        for (row, _) in under.iter().filter(|(_, b)| ended.contains_key(b)) {
            if !versions.only_here.contains(row) {
                versions.only_here.push(*row);
            }
        }
        Ok(())
    }

    /// The next version of the record `over`. `None` for more than one row
    /// carries ([`RECORD_BYTES_MAX`]).
    ///
    /// # Errors
    /// What the drafting refuses; write failures.
    pub(crate) async fn version<S: RecordStore>(
        &self,
        store: &S,
        says: &Says,
        over: &Versions,
        now_ms: u64,
    ) -> Result<Option<NewVersion>, Error> {
        let mut by = Source {
            store: self.writer.store,
            seen: over.seen.clone(),
            origin: self.origin_over(store, over, now_ms).await?,
        };
        by.seen.count_in(&self.writer, now_ms);
        let plain = says.encode(&by);
        if plain.len() > RECORD_BYTES_MAX {
            return Ok(None);
        }
        let dek = arc::fresh_dek().map_err(failed)?;
        let sealed = arc::seal(&dek, &plain, Some(&bound_to(self.agent())))
            .map_err(failed)?
            .to_bytes();
        let cites: Vec<Digest32> = self.cites.iter().map(|r| r.0).collect();
        Ok(Some(NewVersion {
            draft: produce::self_file(
                &self.pen,
                &SelfFile {
                    sealed: &sealed,
                    format: FORMAT,
                    head: self.bindings.first().map(|b| &b.0),
                    cites: &cites,
                    asserted_at_ms: now_ms,
                },
            )?,
            address: Sha256::digest(&sealed).into(),
            dek,
            by,
        }))
    }

    /// The grant that gives the key of the version `row` to `to`.
    fn grant(
        &self,
        row: &RowId,
        address: &[u8; 32],
        dek: &[u8; arc::DEK_LEN],
        to: &Reader,
        now_ms: u64,
    ) -> Result<Draft, Error> {
        let k = &to.key;
        let wrapped = arc::wrap_dek_v2(&k.x25519, &k.ml_kem_768, dek).map_err(failed)?;
        let mut cites = self.cites.clone();
        cites.push(*row);
        produce::key_grant_signed(
            &self.pen,
            &cites,
            &GrantTo {
                voice: &to.voice,
                key: &k.key,
                roster: &to.roster,
            },
            &GrantAxis::Content {
                at_rest_sha256: *address,
                owner: self.agent(),
            },
            &GrantAt::SelfScope,
            arc::WRAP_ALGORITHM_V2,
            wrapped.as_bytes(),
            now_ms,
        )
    }

    /// The grants `version` still lacks, of the keys `keys`: none for one that
    /// lives in the store it was written in or in this one, and none a held
    /// grant has given already. `None` where this node has no key of the version
    /// to give.
    ///
    /// # Errors
    /// Read failures; a content key that takes no wrap.
    pub(crate) async fn grants_owed<S: RecordStore>(
        &self,
        store: &S,
        version: &Note,
        keys: &[Reader],
        now_ms: u64,
    ) -> Result<Option<Vec<Draft>>, Error> {
        let given: BTreeSet<(Key, RowId)> = grants_of(store, self.agent(), &version.row)
            .await?
            .into_iter()
            .flat_map(|g| {
                let to = g.recipient;
                g.cites.into_iter().map(move |c| (to.clone(), c))
            })
            .collect();
        let has_it = |r: &Reader| {
            let lives_in = r.key.store();
            r.key.key == self.writer.key
                || [version.by.store, self.writer.store].contains(&lives_in)
        };
        let owed: Vec<&Reader> = keys
            .iter()
            .filter(|r| !has_it(r) && !given.contains(&(r.key.key.clone(), r.key.occurrence)))
            .collect();
        if owed.is_empty() {
            return Ok(Some(Vec::new()));
        }
        let Loaded::Row(row) = rows::load_row(store, &version.row)
            .await
            .map_err(read_failed)?
        else {
            // Withdrawn since: nobody is given it any more.
            return Ok(Some(Vec::new()));
        };
        let Some((address, _)) = row.payload.as_ref().and_then(sealed_in) else {
            return Ok(Some(Vec::new()));
        };
        let Some(dek) = kept_key(store, &address).await? else {
            return Ok(None);
        };
        owed.into_iter()
            .map(|k| self.grant(&version.row, &address, &dek, k, now_ms))
            .collect::<Result<_, _>>()
            .map(Some)
    }

    /// The withdrawal of the held version `row`; `None` where it is not held.
    ///
    /// # Errors
    /// Read failures.
    pub(crate) async fn withdrawal<D>(
        &self,
        dir: &D,
        row: &RowId,
        now_ms: u64,
    ) -> Result<Option<Draft>, Error>
    where
        D: FederationDirectory + ?Sized,
    {
        let Some(statement) = dir.edition2_voices(row).await?.into_iter().next() else {
            return Ok(None);
        };
        let cites: Vec<Digest32> = self.cites.iter().map(|r| r.0).collect();
        produce::claim_withdraw_voiced(
            &self.pen,
            &statement,
            self.bindings.first().map(|b| &b.0),
            None,
            &cites,
            now_ms,
        )
        .map(Some)
    }
}

/// What names a set of content keys: another key, or content keys stated
/// again, make it another set.
pub(crate) fn digest_of_keys<'a>(keys: impl IntoIterator<Item = &'a Reader>) -> [u8; 32] {
    let mut h = Sha256::new();
    for k in keys.into_iter().map(|r| &r.key) {
        h.update(k.key.as_bytes());
        h.update([0]);
        h.update(k.occurrence.0);
    }
    h.finalize().into()
}

// --------------------------------------------------------- what has changed

/// What a stretch of this node's statements changed of an agent's records.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Changes {
    /// The records a version of which came, went, or can be opened now, each
    /// with its name where one of those versions says it.
    pub(crate) records: BTreeMap<NameKey, Option<String>>,
    /// Rows about the agent, its owner or their keys came: what counts can have
    /// changed for every record.
    pub(crate) standing: bool,
    /// Versions this node has no key for yet.
    pub(crate) sealed: u64,
    /// How many statements were read.
    pub(crate) read: u64,
}

impl Changes {
    fn add(&mut self, learned: Learned) {
        match learned {
            Learned::Of(key, name) => {
                let known = self.records.entry(key).or_default();
                *known = name.or(known.take());
            }
            Learned::Sealed => self.sealed += 1,
            Learned::Other => {}
        }
    }
}

/// Whether the statement is about who one of `whose` is, or about a key that
/// speaks for them.
fn is_about_keys_of(v: &AdmittedRow, whose: &BTreeSet<Key>) -> bool {
    let of_keys = v.family.starts_with("key:")
        || v.family == OCCURRENCE_FAMILY
        || v.family == family_id(OCCURRENCE_REVOCATION_PREFIX)
        || v.family == family_id(super::audience::OWNERSHIP_PREFIX);
    let identity = member(&v.payload, "identity_key_id");
    let about = [Some(v.sub.as_str()), identity, v.author.as_deref()];
    of_keys && about.into_iter().flatten().any(|k| whose.contains(k))
}

/// What the statements of one page changed. `whose` keys decide what counts as
/// said by the agent ([`agent_keys::decided_by`]).
///
/// # Errors
/// Read and write failures.
pub(crate) async fn changes_in<S: RecordStore>(
    store: &S,
    agent: &Key,
    whose: &BTreeSet<Key>,
    page: &[ServedStatement],
    into: &mut Changes,
) -> Result<(), Error> {
    for served in page {
        into.read += 1;
        let Ok(v) = rows::decode_statement(&served.bytes) else {
            continue;
        };
        if is_about_keys_of(&v, whose) {
            into.standing = true;
            continue;
        }
        // The rows of the page that can be a version of a record, or say
        // something of one.
        let of_records: Vec<RowId> =
            if states_a_record(&v.family, &v.row_type, &v.payload) && v.iss == *agent {
                vec![v.row_id]
            } else if let Some(g) = Grant::of(&v, agent) {
                g.cites
            } else if registry_pattern(&v.family) == "file:{version}" {
                let target = v.names.iter().filter(|n| n.role == "target");
                target.map(|n| n.row).collect()
            } else {
                continue;
            };
        for id in of_records {
            into.add(learn(store, agent, &id).await?);
        }
    }
    Ok(())
}

/// Every record noted or held, each row opened that can be.
///
/// # Errors
/// Read and write failures.
pub(crate) async fn all_records<S: RecordStore>(
    store: &S,
    agent: &Key,
    into: &mut Changes,
) -> Result<(), Error> {
    let mut known = BTreeSet::new();
    for n in store.agent_records_noted(agent).await? {
        known.insert(n.row);
        into.add(Learned::Of(n.name_key, n.name));
    }
    let held = rows::rows_about_in_family(store, FILE_FAMILY, agent)
        .await
        .map_err(read_failed)?;
    for id in held.iter().filter(|id| !known.contains(*id)) {
        into.add(learn(store, agent, id).await?);
    }
    Ok(())
}

/// The next page of this node's statements after `at`, and where it ends.
/// `None` for a full page: more may follow.
///
/// # Errors
/// Read failures.
pub(crate) async fn next_page<D>(
    dir: &D,
    at: &StatementCursor,
) -> Result<(Vec<ServedStatement>, StatementCursor, bool), Error>
where
    D: FederationDirectory + ?Sized,
{
    let page = dir.edition2_statements_since(Some(at), MAX_PAGE).await?;
    let end = page.last().map_or(*at, |s| s.cursor);
    let more = page.len() as u64 >= u64::from(MAX_PAGE);
    Ok((page, end, more))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(origin: Option<u64>) -> Source {
        let store = StoreMark::of("x", "m");
        let writer = Writer {
            key: "k".into(),
            store,
        };
        let mut seen = Seen::default();
        seen.count_in(&writer, 7);
        Source {
            store,
            seen,
            origin: origin.map(|since_ms| Origin { since_ms, store }),
        }
    }

    #[test]
    fn what_a_version_says_is_read_back() {
        let is = Says::Is(Record {
            name: "graph/node/LOCAL/user/1".into(),
            content: vec![1, 2, 3],
        });
        for says in [is, Says::Forgotten([9; 32])] {
            for by in [source(None), source(Some(5))] {
                let read = Says::decode(&says.encode(&by));
                assert_eq!(read, Some((says.clone(), by)));
            }
        }
    }

    #[test]
    fn what_is_no_version_is_read_as_none() {
        let text = |s: &str| Value::Text(s.to_owned());
        let read = |m: &[(&str, Value)]| {
            let m = m.iter().map(|(k, v)| (text(k), v.clone())).collect();
            Says::decode(&cde::encode(&sorted_map(m)))
        };
        let by = source(None);
        let whole = [
            ("store", by.store.value()),
            ("seen", by.seen.value()),
            ("content", Value::Bytes(vec![1])),
            ("name", text("n")),
        ];
        assert!(read(&whole).is_some());
        for left_out in 0..whole.len() {
            let mut some = whole.to_vec();
            some.remove(left_out);
            assert_eq!(read(&some), None, "without {}", whole[left_out].0);
        }
        for (name, wrong) in [
            ("origin", Value::Uint(5)),
            ("forgotten", Value::Bytes(vec![9; 31])),
        ] {
            let mut more = whole.to_vec();
            more.push((name, wrong));
            assert_eq!(read(&more), None, "{name}");
        }
        assert_eq!(Says::decode(b"no CBOR"), None);
    }

    /// The home of the agent's first key lacks nothing until it hears that the
    /// records began in another store; a further place lacks everything until it
    /// hears where, and where that is its own store, nothing.
    #[test]
    fn what_a_place_can_lack_of_the_agents() {
        let store = |x| StoreMark::of(x, "m");
        let heard = |s, at_ms: i64| Heard {
            origin: Origin {
                since_ms: 5,
                store: store(s),
            },
            at_us: at_ms * 1000,
        };
        let hand = |key: &str, heard| Hand {
            pen: Pen {
                kid: [1; 32],
                iss: "agent".into(),
            },
            writer: Writer {
                key: key.into(),
                store: store("here"),
            },
            bindings: Vec::new(),
            cites: Vec::new(),
            heard,
            joined_us: None,
        };
        let there = Some(heard("there", 1_000));
        let here = Some(heard("here", 1_000));
        let (soon, later) = (1_000 + NEW_FOR_MS - 1, 1_000 + NEW_FOR_MS);
        for (key, heard, now_ms, lacks) in [
            ("agent", None, soon, Lacks::Nothing),
            ("agent", there, soon, Lacks::Some),
            ("agent", there, later, Lacks::Nothing),
            ("agent", here, soon, Lacks::Nothing),
            ("further", None, later, Lacks::Everything),
            ("further", there, soon, Lacks::Some),
            ("further", there, later, Lacks::Nothing),
            ("further", here, soon, Lacks::Nothing),
        ] {
            let got = hand(key, heard).lacks(now_ms);
            assert_eq!(got, lacks, "{key} {heard:?} {now_ms}");
        }
    }

    /// Where it cannot be told yet whether a key speaks for the agent, a place
    /// goes on by what it went by, and by nothing new.
    #[test]
    fn a_version_counts_by_its_key_and_by_what_was_shown() {
        let agent: Key = "agent".into();
        let yes = |party: &str| Speaks::Yes {
            party: party.into(),
        };
        let not_yet = Speaks::NotYet {
            waits_on: RowId([1; 32]),
        };
        for (speaks, went_by_it, voice) in [
            (yes("agent"), false, Some(Voice::Speaks)),
            (yes("other"), true, Some(Voice::Not)),
            (not_yet.clone(), true, Some(Voice::Speaks)),
            (not_yet, false, Some(Voice::Waits)),
            (Speaks::No, false, Some(Voice::Not)),
            (Speaks::No, true, None),
        ] {
            assert_eq!(Voice::of(&speaks, &agent, went_by_it), voice);
        }
    }
}
