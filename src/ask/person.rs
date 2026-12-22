//! v62.0.3 — **the two reads about one person** that Edge calls: the rows held
//! about an identity that a peer may receive ([`person_rows`]), and the
//! identity's directory entry ([`person_directory`]).
//!
//! Persist decides nothing here. [`person_rows`] gathers candidates by two
//! indexed reads (V304) and asks the ONE audience function every serve path
//! asks ([`crate::ask::audience::may_receive_in`]); a row is returned only on
//! `Yes`. [`person_directory`] composes the seat lane's readings
//! ([`crate::ask::seats`]): the Kernel's answers decide who is live and who
//! owns what.

use crate::ask::admit::{self, Admitted, ConcludedOccurrences};
use crate::ask::audience::{
    live_owner_of, may_receive_in, AudienceContext, AudienceError, MayReceive,
};
use crate::ask::reads::{feed_item, FeedClass};
use crate::ask::rows::{self, Loaded};
use crate::ask::seats::{self, AskError, Device};
use crate::federation::edition2::index_reads::RowSelector;
use crate::federation::edition2::names::RowId;
use crate::federation::FederationDirectory;
use crate::present::Key;
use ciris_verify_core::cde::Value;
use ciris_verify_core::namespace_match::family_id;
use std::collections::{BTreeMap, BTreeSet};

/// The most row ids one [`person_rows`] page carries.
pub const PAGE_MAX: usize = 256;

/// Why a person read could not be answered.
#[derive(Debug, thiserror::Error)]
pub enum PersonError {
    /// A directory read failed.
    #[error("directory: {0}")]
    Directory(Box<crate::federation::Error>),
    /// A seat-lane read failed or waits.
    #[error("seat lane: {0}")]
    Seats(Box<AskError>),
    /// The audience read failed.
    #[error("audience: {0}")]
    Audience(Box<AudienceError>),
    /// A row read failed.
    #[error("rows: {0}")]
    Rows(Box<rows::Error>),
}

impl From<crate::federation::Error> for PersonError {
    fn from(e: crate::federation::Error) -> Self {
        Self::Directory(Box::new(e))
    }
}
impl From<AskError> for PersonError {
    fn from(e: AskError) -> Self {
        Self::Seats(Box::new(e))
    }
}
impl From<AudienceError> for PersonError {
    fn from(e: AudienceError) -> Self {
        Self::Audience(Box::new(e))
    }
}
impl From<rows::Error> for PersonError {
    fn from(e: rows::Error) -> Self {
        Self::Rows(Box::new(e))
    }
}

/// The keys a person's rows are read by: the identity and its live devices.
async fn person_key_set<D>(
    dir: &D,
    identity: &Key,
) -> Result<(BTreeSet<Key>, Vec<Device>), PersonError>
where
    D: FederationDirectory + ?Sized,
{
    let all = seats::devices_of(dir, identity, true, crate::ask::seats::Reader::Everyone).await?;
    let mut keys: BTreeSet<Key> = all
        .iter()
        .filter(|d| d.live)
        .map(|d| d.key.clone())
        .collect();
    keys.insert(identity.clone());
    Ok((keys, all))
}

/// The occurrences `ConcludedOccurrences` answers true for: a fixed set.
struct Proven(BTreeSet<RowId>);

#[async_trait::async_trait]
impl ConcludedOccurrences for Proven {
    async fn is_concluded(&self, occurrence_row_id: &RowId) -> bool {
        self.0.contains(occurrence_row_id)
    }
}

/// v62.8.0 — **the `identity:occurrence` rows of `identity` that stand in its
/// own voice**: a row that names `identity` as its `identity_key_id` and that
/// holds a statement whose issuer is `identity` and whose signing key is
/// proven a key of that issuer, by the door's own reading
/// ([`admit::recheck`], Verify's key-of-issuer rule) over the held key records
/// and these rows themselves: a key is the identity's when it is the
/// identity's own key or the `occurrence_key_id` of a row already in the set,
/// so the set is the fixpoint of that rule over the identity's own held
/// rows. A statement the door holds for want of that proof
/// (`key_not_yet_of_iss`, a key or record it awaits) proves nothing; a
/// statement that waits only on rows it names does (the voice is proven, the
/// row has not concluded). No seat reading is asked.
///
/// The members a row states (`author`, `sub`, `identity_key_id`,
/// `occurrence_key_id`) and a bare `iss` are claims by whoever wrote it; only
/// a verified statement in the identity's voice puts a row in this set. A
/// device's own statement (its `iss` is the device) is no voice of the
/// identity.
///
/// # Errors
/// [`PersonError`] for a failed read.
pub(crate) async fn voiced_rows<D>(dir: &D, identity: &Key) -> Result<BTreeSet<RowId>, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    let occ = family_id("identity:occurrence");
    let ids = rows::select(dir, &RowSelector::OccurrenceKey(identity.clone())).await?;
    // Each candidate with the statements it holds in the identity's voice.
    let mut cands: Vec<(RowId, Vec<[u8; 32]>)> = Vec::new();
    for id in ids {
        let mut sids = Vec::new();
        for bytes in dir.edition2_voices(&id).await? {
            let Ok(a) = rows::decode_statement(&bytes) else {
                continue;
            };
            let names_it = a
                .payload
                .get_text("identity_key_id")
                .and_then(Value::as_text)
                == Some(identity.as_str());
            if a.family == occ && a.iss == *identity && names_it {
                sids.push(a.statement_id);
            }
        }
        if !sids.is_empty() {
            cands.push((id, sids));
        }
    }
    let now_ms = u64::try_from(crate::host::clock::now().timestamp_millis()).unwrap_or(0);
    let mut proven: BTreeSet<RowId> = BTreeSet::new();
    loop {
        let mut grew = false;
        for (id, sids) in &cands {
            if proven.contains(id) {
                continue;
            }
            let concluded = Proven(proven.clone());
            for sid in sids {
                let read = admit::recheck(dir, sid, &concluded, now_ms).await;
                if matches!(
                    read,
                    Ok(Admitted::Kept { .. })
                        | Ok(Admitted::Held {
                            waits_on_key: None,
                            key_not_yet_of_iss: None,
                            key_walk_truncated: false,
                            ..
                        })
                ) {
                    proven.insert(*id);
                    grew = true;
                    break;
                }
            }
        }
        if !grew {
            break;
        }
    }
    Ok(proven)
}

/// The families of a node's own key and route: its key records and their
/// revocations, its occurrence rows and theirs (the families of the key lane,
/// [`rows::key_lane`]).
const NODE_FAMILIES: [&str; 4] = [
    "key:record",
    "key:revocation",
    "identity:occurrence",
    "identity:occurrence_revocation",
];

/// v62.3.2 (CIRISServer#920) — **the key and route rows of the nodes the
/// person owns** ([`crate::ask::audience::owned_nodes`]), whose `sub` is the
/// node. A peer that adds the person by code asks for the person's rows and
/// reaches the person through a node: the owner bindings alone name a node
/// the peer holds no key record or route of. These are candidates like every
/// other; [`may_receive_in`] decides each. A node whose bindings wait is not
/// listed (the stricter reading); so is every node, if the person's keys wait.
async fn node_rows<D>(
    rd: &mut Reader<'_, D>,
    identity: &Key,
) -> Result<BTreeSet<RowId>, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    rd.work.store_reads += 1;
    let owned = match crate::ask::audience::owned_nodes(rd.dir, identity).await {
        Ok(o) => o,
        Err(AudienceError::Waiting { .. }) => return Ok(BTreeSet::new()),
        Err(e) => return Err(e.into()),
    };
    let mut out = BTreeSet::new();
    rd.node_keys.extend(owned.iter().map(|n| n.node.clone()));
    for n in &owned {
        for f in NODE_FAMILIES {
            rd.work.store_reads += 1;
            out.extend(rows::rows_about_in_family(rd.dir, &family_id(f), &n.node).await?);
        }
    }
    Ok(out)
}

/// The rows of `set` strictly after `pos`.
fn after(set: &BTreeSet<RowId>, pos: Option<&RowId>) -> BTreeSet<RowId> {
    match pos {
        Some(p) => set
            .range((std::ops::Bound::Excluded(*p), std::ops::Bound::Unbounded))
            .copied()
            .collect(),
        None => set.clone(),
    }
}

/// The work one [`person_rows`] call did, so a caller's witness can compare
/// two calls (CC 5.4.6: a stranger must not learn whether an unannounced
/// identity exists by what the answer COSTS). Counted in this module around
/// each logical store read it makes and each candidate it audience-reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PersonWork {
    /// Logical store reads: one per directory page read, per seat-lane or
    /// owner reading, per row load, and the one audience-context load.
    pub store_reads: u32,
    /// Candidate rows put to the audience read ([`may_receive_in`]).
    pub candidates: u32,
}

/// One row [`person_rows`] returns, as Edge serves it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersonRow {
    /// The row id (the cursor is this).
    pub row: RowId,
    /// The id of every held statement of the row that is a voice of its
    /// `iss` (v62.8.0: an unproven statement is not listed).
    pub statements: Vec<[u8; 32]>,
    /// The serving class of the row's family ([`FEED_CLASSES`]).
    pub class: FeedClass,
}

/// One [`person_rows`] page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersonPage {
    /// The rows the peer may receive, ascending by row id.
    pub rows: Vec<PersonRow>,
    /// `Some(last row id returned)` when the page is full (a further page may
    /// be empty), `None` when the rows are exhausted.
    pub next: Option<RowId>,
    /// What the call cost.
    pub work: PersonWork,
}

/// The per-call state of the audience reads: the context, the verdicts
/// already read (a row is audience-read once per call), and the work done.
struct Reader<'a, D: ?Sized> {
    dir: &'a D,
    ctx: AudienceContext,
    peer: &'a Key,
    yes: BTreeMap<RowId, bool>,
    work: PersonWork,
    /// The identity asked about.
    identity: &'a Key,
    /// The nodes the identity owns, once read ([`node_rows`]): an occurrence
    /// row of one of them is listed under that node's own voice.
    node_keys: BTreeSet<Key>,
    /// Per identity, its occurrence rows in its own voice ([`voiced_rows`]).
    voices: BTreeMap<Key, BTreeSet<RowId>>,
    /// Whether a row may be listed for the identity ([`Reader::voiced`]).
    voiced: BTreeMap<RowId, bool>,
}

impl<D> Reader<'_, D>
where
    D: FederationDirectory + ?Sized,
{
    /// Whether `id` may be listed for the identity at all: any row that is
    /// not an `identity:occurrence` add, and an occurrence add only where it
    /// is in the voice of the identity it names ([`voiced_rows`]) and that
    /// identity is the one asked about or a node it owns. The members an
    /// occurrence states (`author`, `identity_key_id`, `occurrence_key_id`,
    /// the `sub`) are the writer's claims and select nothing here.
    async fn voiced(&mut self, id: &RowId) -> Result<bool, PersonError> {
        if let Some(v) = self.voiced.get(id) {
            return Ok(*v);
        }
        let v = self.voiced_read(id).await?;
        self.voiced.insert(*id, v);
        Ok(v)
    }

    async fn voiced_read(&mut self, id: &RowId) -> Result<bool, PersonError> {
        self.work.store_reads += 1;
        let held = self.dir.edition2_voices(id).await?;
        let Some(head) = held.iter().find_map(|b| rows::decode_statement(b).ok()) else {
            return Ok(true);
        };
        if head.family != family_id("identity:occurrence") {
            return Ok(true);
        }
        let Some(named) = head
            .payload
            .get_text("identity_key_id")
            .and_then(Value::as_text)
            .map(str::to_owned)
        else {
            return Ok(false);
        };
        if &named != self.identity && !self.node_keys.contains(&named) {
            return Ok(false);
        }
        if !self.voices.contains_key(&named) {
            self.work.store_reads += 1;
            let set = voiced_rows(self.dir, &named).await?;
            self.voices.insert(named.clone(), set);
        }
        Ok(self.voices.get(&named).is_some_and(|s| s.contains(id)))
    }

    async fn may(&mut self, id: &RowId) -> Result<bool, PersonError> {
        if let Some(v) = self.yes.get(id) {
            return Ok(*v);
        }
        self.work.candidates += 1;
        let v = may_receive_in(self.dir, &self.ctx, id, self.peer).await? == MayReceive::Yes;
        self.yes.insert(*id, v);
        Ok(v)
    }
}

/// **The row ids held about `identity` that `peer` may receive**, one page.
///
/// Held about the person: rows the identity (or one of its live devices)
/// authored, rows whose `sub` is the identity or one of its live devices, the
/// `identity:occurrence` rows of every device it ever added (an evicted
/// device's included), the owner bindings those keys authored, and the key
/// and route rows of the nodes the person owns (v62.3.2, [`node_rows`]: a
/// peer that adds the person by code reaches it through one). Ordered by
/// row id; `cursor` is the last row id of the previous page (`None`: from the
/// first); `limit` counts STATEMENT ids and is capped at [`PAGE_MAX`]: a page
/// is cut on a row boundary, and a row whose own ids pass the limit is
/// returned alone. A row's statement ids ascend.
///
/// An `identity:occurrence` row is a candidate only under its identity's own
/// voice ([`voiced_rows`]); the members it states name no one.
///
/// A row is returned only where [`may_receive_in`] answers `Yes` for `peer`:
/// no second audience rule lives here. A row the audience read cannot decide
/// (`Undecided`, `Waiting`) is not returned.
///
/// **Two paths.** If `peer` is the person (the identity, one of its devices,
/// or a node it owns) the person's whole key set is read. Otherwise the store
/// loads only rows that CAN reach a stranger: the person's keys' rows whose
/// stated placement is not `self` (V305 partial indexes), and the rows
/// addressed to the peer (or the keys it holds) that the person wrote; and,
/// once the person publicly exists for the peer (one of its rows not at
/// `self` is the peer's to receive), the key and route rows of its nodes. No
/// self-placed row of the identity is read, so an identity that holds only
/// such rows costs exactly what an identity never held costs (CC 5.4.6); see
/// [`PersonPage::work`].
///
/// # Errors
/// [`PersonError`].
pub async fn person_rows<D>(
    dir: &D,
    identity: &Key,
    peer: &Key,
    limit: usize,
    cursor: Option<&RowId>,
) -> Result<PersonPage, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    rows::held(
        dir,
        Box::pin(person_rows_read(dir, identity, peer, limit, cursor)),
    )
    .await
}

async fn person_rows_read<D>(
    dir: &D,
    identity: &Key,
    peer: &Key,
    limit: usize,
    cursor: Option<&RowId>,
) -> Result<PersonPage, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    let limit = limit.min(PAGE_MAX);
    if limit == 0 {
        return Ok(PersonPage {
            rows: Vec::new(),
            next: None,
            work: PersonWork::default(),
        });
    }
    let mut work = PersonWork::default();
    let (own, peer_keys) = peer_standing(dir, identity, peer, &mut work).await?;
    let ctx = AudienceContext::load(dir).await?;
    work.store_reads += 1;
    let mut rd = Reader {
        dir,
        ctx,
        peer,
        yes: BTreeMap::new(),
        work,
        identity,
        node_keys: BTreeSet::new(),
        voices: BTreeMap::new(),
        voiced: BTreeMap::new(),
    };
    let (ids, next) = if own {
        own_rows(&mut rd, identity, limit, cursor).await?
    } else {
        other_rows(&mut rd, identity, &peer_keys, limit, cursor).await?
    };
    // `limit` counts STATEMENT ids, cut on row boundaries: a row whose ids
    // would pass it starts the next page; a row whose own ids pass it is
    // returned alone (never dropped, never split).
    let mut rows = Vec::with_capacity(ids.len());
    let mut total = 0usize;
    let mut cut = false;
    let proofs = rows::proof_state(dir).await;
    for id in ids {
        let held = dir.edition2_voices(&id).await?;
        rd.work.store_reads += 1;
        let mut statements = Vec::new();
        let mut class = FeedClass::Rest;
        for b in &held {
            let Ok(item) = feed_item(b) else { continue };
            // v62.8.0 — a row is listed by its PROVEN statements: a held
            // statement that is no voice of its `iss` is not served, whatever
            // else the row holds.
            if let Ok(v) = rows::decode_statement(b) {
                if !crate::ask::voice_gate::is_proven(dir, proofs.as_deref(), &v).await? {
                    continue;
                }
            }
            statements.push(item.statement_id);
            class = item.class;
        }
        if statements.is_empty() {
            continue;
        }
        // ascending statement id, whatever order the backend returns
        statements.sort_unstable();
        if !rows.is_empty() && total + statements.len() > limit {
            cut = true;
            break;
        }
        total += statements.len();
        rows.push(PersonRow {
            row: id,
            statements,
            class,
        });
        if total >= limit {
            cut = true;
            break;
        }
    }
    let next = if cut {
        rows.last().map(|r: &PersonRow| r.row)
    } else {
        next
    };
    Ok(PersonPage {
        rows,
        next,
        work: rd.work,
    })
}

/// The person a key acts for; a key whose rows are not all held (a wait) is
/// no one's here: the stricter reading, and the same for every identity asked.
async fn person_of<D>(dir: &D, key: &Key) -> Result<Option<Key>, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    match seats::person_of_key(dir, key, crate::ask::seats::Reader::Everyone).await {
        Ok(p) => Ok(p),
        Err(AskError::Waiting { .. }) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Whether `peer` is the person (own) and the keys the audience read lets
/// `peer` receive for: itself, its one live owner, that owner's person and
/// that person's keys (the readings `may_receive_in` makes of the PEER). Every
/// read is keyed by the peer, never by the identity asked about, except the
/// last comparison, which reads nothing.
async fn peer_standing<D>(
    dir: &D,
    identity: &Key,
    peer: &Key,
    work: &mut PersonWork,
) -> Result<(bool, BTreeSet<Key>), PersonError>
where
    D: FederationDirectory + ?Sized,
{
    let mut held: BTreeSet<Key> = BTreeSet::from([peer.clone()]);
    let mut own = peer == identity;
    work.store_reads += 1;
    if person_of(dir, peer).await?.as_ref() == Some(identity) {
        own = true;
    }
    work.store_reads += 1;
    if let Some(owner) = live_owner_of(dir, peer).await? {
        work.store_reads += 1;
        let person = person_of(dir, &owner)
            .await?
            .unwrap_or_else(|| owner.clone());
        work.store_reads += 1;
        held.insert(owner.clone());
        held.insert(person.clone());
        match seats::person_keys(dir, &person).await {
            Ok(keys) => held.extend(keys),
            Err(AskError::Waiting { .. }) => {}
            Err(e) => return Err(e.into()),
        }
        if &owner == identity || &person == identity {
            own = true;
        }
    }
    Ok((own, held))
}

/// The own path: the person's whole key set (the identity and its live
/// devices), each key's rows in any placement, every device's occurrence
/// row, and the key and route rows of the nodes it owns ([`node_rows`]).
async fn own_rows<D>(
    rd: &mut Reader<'_, D>,
    identity: &Key,
    limit: usize,
    cursor: Option<&RowId>,
) -> Result<(Vec<RowId>, Option<RowId>), PersonError>
where
    D: FederationDirectory + ?Sized,
{
    let dir = rd.dir;
    rd.work.store_reads += 1;
    let (keys, devices) = person_key_set(dir, identity).await?;
    let mut fixed: BTreeSet<RowId> = devices.iter().filter_map(|d| d.occurrence_row).collect();
    fixed.extend(node_rows(rd, identity).await?);
    let mut out: Vec<RowId> = Vec::with_capacity(limit);
    let mut pos: Option<RowId> = cursor.copied();
    loop {
        // The first PAGE_MAX candidates after `pos`: the first PAGE_MAX of the
        // union lie within the first PAGE_MAX of each side.
        let mut cands = after(&fixed, pos.as_ref());
        for k in &keys {
            rd.work.store_reads += 1;
            cands.extend(dir.edition2_rows_of_key(k, pos.as_ref(), PAGE_MAX).await?);
        }
        let batch: Vec<RowId> = cands.into_iter().take(PAGE_MAX).collect();
        for id in &batch {
            if rd.voiced(id).await? && rd.may(id).await? {
                out.push(*id);
                if out.len() == limit {
                    return Ok((out, Some(*id)));
                }
            }
        }
        match batch.last() {
            Some(last) if batch.len() == PAGE_MAX => pos = Some(*last),
            _ => return Ok((out, None)),
        }
    }
}

/// The other path: a peer that is not the person. See [`person_rows`].
async fn other_rows<D>(
    rd: &mut Reader<'_, D>,
    identity: &Key,
    peer_keys: &BTreeSet<Key>,
    limit: usize,
    cursor: Option<&RowId>,
) -> Result<(Vec<RowId>, Option<RowId>), PersonError>
where
    D: FederationDirectory + ?Sized,
{
    let dir = rd.dir;
    // Does the identity PUBLICLY exist for this peer: does it hold a row, in a
    // placement other than `self`, that the peer may receive? Only then is
    // its device set read (existence is already public there).
    let mut public = false;
    let mut at: Option<RowId> = None;
    'probe: loop {
        rd.work.store_reads += 1;
        let page = dir
            .edition2_rows_open_of_key(identity, at.as_ref(), PAGE_MAX)
            .await?;
        for id in &page {
            if rd.voiced(id).await? && rd.may(id).await? {
                public = true;
                break 'probe;
            }
        }
        match page.last() {
            Some(last) if page.len() == PAGE_MAX => at = Some(*last),
            _ => break,
        }
    }
    // The occurrence rows are authored by the identity: the identity's own
    // non-self rows already carry every occurrence a stranger may receive, so
    // no per-device occurrence set is added (it would cost in proportion to
    // the self-placed devices).
    let mut keys: BTreeSet<Key> = BTreeSet::from([identity.clone()]);
    // The key and route rows of the person's nodes: read only where the
    // person publicly exists, like the device set (CC 5.4.6).
    let mut nodes: BTreeSet<RowId> = BTreeSet::new();
    if public {
        rd.work.store_reads += 1;
        match person_key_set(dir, identity).await {
            Ok((all, _)) => keys = all,
            // The devices are not all readable yet: the identity's own keys
            // only, the stricter reading (a wait is not an answer).
            Err(PersonError::Seats(e)) if matches!(*e, AskError::Waiting { .. }) => {}
            Err(e) => return Err(e),
        }
        nodes = node_rows(rd, identity).await?;
    }
    // Whose person a key is, read once per key per call.
    let mut belongs: BTreeMap<Key, bool> = BTreeMap::new();
    let mut out: Vec<RowId> = Vec::with_capacity(limit);
    let mut pos: Option<RowId> = cursor.copied();
    loop {
        let mut cands = after(&nodes, pos.as_ref());
        for k in &keys {
            rd.work.store_reads += 1;
            cands.extend(
                dir.edition2_rows_open_of_key(k, pos.as_ref(), PAGE_MAX)
                    .await?,
            );
        }
        // Rows addressed to the peer (or a key it holds) that the person
        // wrote or is the subject of: the first PAGE_MAX such rows after `pos`.
        let mut addressed: BTreeSet<RowId> = BTreeSet::new();
        for k in peer_keys {
            let mut at = pos;
            let mut got = 0usize;
            loop {
                rd.work.store_reads += 1;
                let page = dir
                    .edition2_rows_addressed_to(k, at.as_ref(), PAGE_MAX)
                    .await?;
                for id in &page {
                    if of_person(rd, identity, id, &mut belongs).await? {
                        addressed.insert(*id);
                        got += 1;
                    }
                }
                match page.last() {
                    Some(last) if page.len() == PAGE_MAX && got < PAGE_MAX => at = Some(*last),
                    _ => break,
                }
            }
        }
        cands.extend(addressed);
        let batch: Vec<RowId> = cands.into_iter().take(PAGE_MAX).collect();
        for id in &batch {
            if rd.voiced(id).await? && rd.may(id).await? {
                out.push(*id);
                if out.len() == limit {
                    return Ok((out, Some(*id)));
                }
            }
        }
        match batch.last() {
            Some(last) if batch.len() == PAGE_MAX => pos = Some(*last),
            _ => return Ok((out, None)),
        }
    }
}

/// Whether the row's author or `sub` is the identity or a key of its person,
/// read through the KEY's own person (`seats::person_of_key`), never through
/// the identity's rows.
async fn of_person<D>(
    rd: &mut Reader<'_, D>,
    identity: &Key,
    id: &RowId,
    memo: &mut BTreeMap<Key, bool>,
) -> Result<bool, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    rd.work.store_reads += 1;
    let Loaded::Row(r) = rows::load_row(rd.dir, id).await? else {
        return Ok(false);
    };
    let mut named: Vec<Key> = vec![r.sub.clone()];
    named.extend(r.author.clone());
    for k in named {
        if &k == identity {
            return Ok(true);
        }
        let v = match memo.get(&k) {
            Some(v) => *v,
            None => {
                rd.work.store_reads += 1;
                let v = person_of(rd.dir, &k).await?.as_ref() == Some(identity);
                memo.insert(k, v);
                v
            }
        };
        if v {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The identity's current key record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRecordFacts {
    /// The `key:record` row (of the held ones, the latest stated
    /// `asserted_at`, then the greatest row id: a selection).
    pub row: RowId,
    /// Its stated `asserted_at`, POSIX ms.
    pub asserted_at_ms: i64,
    /// Whether the key has revoked itself (the Kernel's `key_end::revoked_at`).
    pub revoked: bool,
}

/// A live device with the placement its occurrence row states.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceEntry {
    /// The device and what its occurrence row writes.
    pub device: Device,
    /// The `cohort_scope` the occurrence row states.
    pub scope: Option<String>,
    /// The group id it names (`community_id` or `family_id`).
    pub group: Option<String>,
    /// The `for_key_id` of an addressed occurrence.
    pub for_key_id: Option<String>,
}

pub use crate::ask::audience::OwnedNode;

/// v62.3.0 (CC rc23 2.6.8, CC 5.4.6; CIRISServer#942) — one contact of a
/// person: a live owner binding of one of the person's nodes ADDRESSED to the
/// contact (`for_key_id`), with the code it was added from, if it states one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contact {
    /// The contact (`for_key_id`).
    pub contact: Key,
    /// `contact_code`: the FedCode exactly as handed (`CIRIS-V4-…`). Unsigned
    /// and no authority: a dial hint source, never a credential.
    pub contact_code: Option<String>,
    /// The person's node the binding binds.
    pub node: Key,
    /// The binding row.
    pub binding: RowId,
}

/// One call's answer: everything the seat lane says of the identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersonDirectory {
    /// The identity asked.
    pub identity: Key,
    /// Its current key record, `None` where none is held.
    pub key_record: Option<KeyRecordFacts>,
    /// Its live devices (`seat::person_keys`), with occurrence rows and scopes.
    pub devices: Vec<DeviceEntry>,
    /// The nodes its live owner bindings bind.
    pub owned_nodes: Vec<OwnedNode>,
    /// v62.3.0 — its contacts ([`contacts_of`]).
    pub contacts: Vec<Contact>,
}

/// **The person's directory entry**, composed of the seat lane's readings:
/// `key:record`, [`seats::devices_of`] (live), [`seats::owner_reading`] over
/// the nodes its keys bound. A node whose
/// bindings are not all held, or that is not owned by one of the person's
/// keys, is not listed (a wait is not an answer).
///
/// # Errors
/// [`PersonError`].
pub async fn person_directory<D>(dir: &D, identity: &Key) -> Result<PersonDirectory, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    // v62.5.3 — over the kept state (a pure read).
    rows::held(dir, Box::pin(person_directory_read(dir, identity))).await
}

async fn person_directory_read<D>(dir: &D, identity: &Key) -> Result<PersonDirectory, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    // the key record
    let mut best: Option<(i64, RowId)> = None;
    for id in rows::rows_about_in_family(dir, &family_id("key:record"), identity).await? {
        if let Loaded::Row(r) = rows::load_row(dir, &id).await? {
            let k = (r.asserted_at_ms, id);
            if best.as_ref().is_none_or(|b| k > *b) {
                best = Some(k);
            }
        }
    }
    let key_record = match best {
        Some((asserted_at_ms, row)) => Some(KeyRecordFacts {
            row,
            asserted_at_ms,
            revoked: seats::key_revoked_at(dir, identity, None).await?,
        }),
        None => None,
    };
    // the live devices
    let mut devices = Vec::new();
    for device in
        seats::devices_of(dir, identity, false, crate::ask::seats::Reader::Everyone).await?
    {
        let (mut scope, mut group, mut for_key_id) = (None, None, None);
        if let Some(row) = device.occurrence_row {
            if let Loaded::Row(r) = rows::load_row(dir, &row).await? {
                let text = |m: &str| {
                    r.payload
                        .as_ref()
                        .and_then(|p| p.get_text(m))
                        .and_then(Value::as_text)
                        .map(str::to_owned)
                };
                scope = text("cohort_scope");
                group = text("family_id").or_else(|| text("community_id"));
                for_key_id = text("for_key_id");
            }
        }
        devices.push(DeviceEntry {
            device,
            scope,
            group,
            for_key_id,
        });
    }
    // the owned nodes, and the contacts their live bindings are addressed to
    let owned = crate::ask::audience::owned_nodes(dir, identity).await?;
    let contacts = contacts_in(dir, &owned).await?;
    Ok(PersonDirectory {
        identity: identity.clone(),
        key_record,
        devices,
        owned_nodes: owned,
        contacts,
    })
}

/// v62.6.0 — whether a node answers for a key, as one store can say.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeAnswersFor {
    /// The node is the key itself, or a node the key's person owns by a
    /// binding this store holds.
    Yes,
    /// This store holds the node as ANOTHER person's: its one live owner
    /// (`owner`) is not of the key's person.
    NoHeldAsAnothers {
        /// The node's owner, as this store reads it.
        owner: Key,
    },
    /// This store knows nodes of the key's person, and the node is not one
    /// of them; or (v62.6.1) the key is a node key, which only that node
    /// answers for. A person who announced a node has said in public which
    /// nodes answer for them; whether to honour one of their unannounced
    /// nodes anyway is the caller's rule (a seat refuses it today).
    NoNotAmongKnown,
    /// This store cannot say: it holds no self-signed record of the key, or
    /// no node of the key's person (an unannounced person's owner bindings
    /// are placed at `self`, and a seat never holds them).
    CannotSay,
    /// A row the answer needs is not held yet.
    Waiting {
        /// The rows waited on.
        lacks: Vec<RowId>,
    },
}

/// v62.6.0 (Edge's mail claims and direct links; CIRISServer#926) — **does
/// `node` answer for `key`, as this store can say?** One reading, so the
/// rule lives in one place:
///
/// 1. `node` is `key`: [`NodeAnswersFor::Yes`].
/// 2. No self-signed record of `key` is held: [`NodeAnswersFor::CannotSay`].
/// 3. `key`'s person (`seats::person_of_key`, else `key`) owns `node` by a
///    binding held here (`audience::owned_nodes`): `Yes`.
/// 4. The node's own held bindings (room keys' in-room bindings set aside)
///    read one live owner whose person is not `key`'s:
///    [`NodeAnswersFor::NoHeldAsAnothers`].
/// 5. The store knows other nodes of `key`'s person:
///    [`NodeAnswersFor::NoNotAmongKnown`].
/// 6. Otherwise: `CannotSay`.
///
/// A reading that lacks a row answers [`NodeAnswersFor::Waiting`] naming
/// it, never a `No`.
///
/// # Errors
/// [`PersonError`].
pub async fn node_answers_for<D>(
    dir: &D,
    node: &Key,
    key: &Key,
) -> Result<NodeAnswersFor, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    rows::held(dir, Box::pin(node_answers_for_read(dir, node, key))).await
}

async fn node_answers_for_read<D>(
    dir: &D,
    node: &Key,
    key: &Key,
) -> Result<NodeAnswersFor, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    use crate::ask::audience::{not_by_room_keys, owned_nodes, person_of_owner, OWNERSHIP_PREFIX};
    let wait = |lacks: Vec<RowId>| Ok(NodeAnswersFor::Waiting { lacks });
    if node == key {
        return Ok(NodeAnswersFor::Yes);
    }
    let types = match crate::ask::admit::type_of_key_or_its_person(dir, key).await {
        Ok(Some(t)) => t,
        Ok(None) => return Ok(NodeAnswersFor::CannotSay),
        Err(AskError::Waiting {
            mut lacks,
            not_presentable,
        }) => {
            lacks.extend(not_presentable.into_iter().map(|(i, _)| i));
            return wait(lacks);
        }
        Err(e) => return Err(e.into()),
    };
    // v62.6.1 (CIRISPersist#1326) — a node key is answered for by that node
    // alone: any other claimer is a No, whatever the store knows of the
    // node's person. It was `CannotSay` where the person's nodes were not
    // known, and a seat honours that unchecked, so mail addressed to one
    // node's key could be delivered to another node.
    if types.iter().any(|t| t == "node") {
        return Ok(NodeAnswersFor::NoNotAmongKnown);
    }
    let person = match seats::person_of_key(dir, key, crate::ask::seats::Reader::Everyone).await {
        Ok(p) => p.unwrap_or_else(|| key.clone()),
        Err(AskError::Waiting {
            mut lacks,
            not_presentable,
        }) => {
            lacks.extend(not_presentable.into_iter().map(|(i, _)| i));
            return wait(lacks);
        }
        Err(e) => return Err(e.into()),
    };
    let owned = match owned_nodes(dir, &person).await {
        Ok(o) => o,
        Err(AudienceError::Waiting { lacks }) => return wait(lacks),
        Err(e) => return Err(e.into()),
    };
    if owned.iter().any(|n| &n.node == node) {
        return Ok(NodeAnswersFor::Yes);
    }
    // The node's own held bindings: is it held as another person's?
    let ids = rows::rows_about_in_family(dir, &family_id(OWNERSHIP_PREFIX), node).await?;
    let ids = match not_by_room_keys(dir, &ids).await {
        Ok(i) => i,
        Err(AudienceError::Waiting { lacks }) => return wait(lacks),
        Err(e) => return Err(e.into()),
    };
    if !ids.is_empty() {
        match seats::owner_reading(dir, node, &ids, crate::ask::seats::Reader::Everyone).await {
            Ok(r) => {
                if let Some(owner) = r.owner {
                    let theirs = match person_of_owner(dir, &owner).await {
                        Ok(p) => p,
                        Err(AudienceError::Waiting { lacks }) => return wait(lacks),
                        Err(e) => return Err(e.into()),
                    };
                    if theirs != person {
                        return Ok(NodeAnswersFor::NoHeldAsAnothers { owner });
                    }
                }
            }
            Err(AskError::Waiting {
                mut lacks,
                not_presentable,
            }) => {
                lacks.extend(not_presentable.into_iter().map(|(i, _)| i));
                return wait(lacks);
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(if owned.is_empty() {
        NodeAnswersFor::CannotSay
    } else {
        NodeAnswersFor::NoNotAmongKnown
    })
}

/// **The contacts of `identity`** (CC rc23 2.6.8; CIRISServer#942): the live
/// owner bindings of the person's nodes ([`crate::ask::audience::owned_nodes`])
/// that are addressed to one contact (`for_key_id`), each with its
/// `contact_code`. Ordered by node, then binding. Readable on every node of
/// the person (an addressed binding's audience is the signer's self and the
/// contact, `ask::addressed`), so a later device lists them too.
///
/// # Errors
/// [`PersonError`].
pub async fn contacts_of<D>(dir: &D, identity: &Key) -> Result<Vec<Contact>, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    rows::held(
        dir,
        Box::pin(async {
            let owned = crate::ask::audience::owned_nodes(dir, identity).await?;
            contacts_in(dir, &owned).await
        }),
    )
    .await
}

pub use crate::ask::owed::EndedBy;

/// v63.3.1 (CC 2.6.7, CC 2.4.1.1) -- one end of one contact: a binding of
/// one of the person's nodes, addressed to the contact, that its owner ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactEnd {
    /// The contact (`for_key_id` of the ended binding).
    pub contact: Key,
    /// The person's node the binding bound.
    pub node: Key,
    /// The ended binding row.
    pub binding: RowId,
    /// The row that ends it.
    pub ended_by: RowId,
    /// How it was ended.
    pub how: EndedBy,
    /// The instant the ending row states (`asserted_at`, POSIX ms).
    pub at_ms: u64,
}

/// What [`contact_ends`] found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContactEnds {
    /// Every end, ordered by contact, node, binding, instant, ending row.
    pub ends: Vec<ContactEnd>,
    /// Rows a reading waited on: ends that rest on them are not listed yet.
    /// Never "no end" while a row is missing.
    pub waiting: Vec<RowId>,
    /// Rows that could not be judged: `(subject, reason token)`. The read
    /// went on without them.
    pub failed: Vec<(String, String)>,
}

impl ContactEnds {
    /// The latest instant at which each contact was ended: the instant a
    /// host compares with the one at which it accepted the contact. An end
    /// after the acceptance ends the contact; an acceptance after the end is
    /// a fresh contact.
    #[must_use]
    pub fn latest(&self) -> BTreeMap<Key, u64> {
        let mut out: BTreeMap<Key, u64> = BTreeMap::new();
        for e in &self.ends {
            let at = out.entry(e.contact.clone()).or_insert(e.at_ms);
            *at = (*at).max(e.at_ms);
        }
        out
    }
}

/// v63.3.1 (CC 2.6.7: "Withdrawing the binding ends the contact on every node
/// of the signer's self"; CC 2.4.1.1: an owner's revocation under the
/// owner-binding "ends the owner-binding's standing"; CIRISServer#956) --
/// **the contacts `identity` ended, and when**: each binding of a node the
/// person owns that was addressed to a contact, is no longer live, and was
/// ended in the owner's name, with the ending row and the instant it states.
/// A contact is a live addressed binding ([`contacts_of`]), so any end of
/// that binding ends the contact.
///
/// The same reading [`crate::ask::owed::owed_by`] rests on: a contact ended
/// after the caller accepted it owes no binding on any node, until it is
/// accepted again. A node on first sight of an end drops the contact and
/// signs nothing new for it; it does not take the contact back from a
/// binding older than the end. A binding of another node that is still live
/// stands until it is ended in turn ([`contacts_of`] still lists it).
///
/// Ends are read at the instant each states. The Constitution's reading is
/// by the rows' past, and for one person's rows the instants agree; Persist
/// reads the instants until the Kernel carries that reading itself. Ends on
/// a node the person no longer owns are not listed.
///
/// # Errors
/// [`PersonError`] for a failed read; a reading that waits is listed in
/// [`ContactEnds::waiting`], never an error.
pub async fn contact_ends<D>(dir: &D, identity: &Key) -> Result<ContactEnds, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    rows::held(dir, Box::pin(contact_ends_read(dir, identity))).await
}

async fn contact_ends_read<D>(dir: &D, identity: &Key) -> Result<ContactEnds, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    use crate::ask::owed::{nodes_and_owners, not_live_addressed, OwedReading};
    let mut scratch = OwedReading::default();
    let mut out = ContactEnds::default();
    // The nodes whose bindings are not all held are left out of the list:
    // the rows they wait on are named, so a missing row is never "no end".
    if let Some((owned, owners)) = nodes_and_owners(dir, identity, true, &mut scratch).await? {
        for n in &owned {
            for f in not_live_addressed(dir, n, &owners, None, &mut scratch).await? {
                for e in &f.ends {
                    out.ends.push(ContactEnd {
                        contact: f.contact.clone(),
                        node: n.node.clone(),
                        binding: f.binding,
                        ended_by: e.row,
                        how: e.by,
                        at_ms: u64::try_from(e.at_ms).unwrap_or(0),
                    });
                }
            }
        }
    }
    out.ends.sort_by(|a, b| {
        (&a.contact, &a.node, &a.binding, a.at_ms, &a.ended_by).cmp(&(
            &b.contact,
            &b.node,
            &b.binding,
            b.at_ms,
            &b.ended_by,
        ))
    });
    scratch.waiting.sort();
    scratch.waiting.dedup();
    out.waiting = scratch.waiting;
    out.failed = scratch.failed;
    Ok(out)
}

async fn contacts_in<D>(dir: &D, owned: &[OwnedNode]) -> Result<Vec<Contact>, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    // The one listing of a person's addressed bindings (v62.5.2:
    // `audience::addressed_bindings`, which the address read asks too).
    Ok(crate::ask::audience::addressed_bindings(dir, owned)
        .await?
        .into_iter()
        .map(|b| Contact {
            contact: b.contact,
            contact_code: b.contact_code,
            node: b.node,
            binding: b.binding,
        })
        .collect())
}
