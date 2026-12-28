//! v62.3.0 (CIRISPersist#1323; CIRISConstitution#262, CC rc23 3.3.2,
//! 4.4.3.16, 4.4.3.22) — **a key grant is addressed to a VOICE**: does a
//! held `key_grant:{axis}:v1` row conclude?
//!
//! One row per recipient KEY. Its `sub` is the voice (the person where a
//! roster seats identity keys; in a private room the seated room voice), and
//! `recipient_key` (an identity-ref, REQUIRED on every axis, refused at the
//! door without it) names the one key of that voice the wrap is made to. Two
//! readings void a grant; each reads the roster, so each is a void under CC
//! 2.7.3 (the row concludes nothing), never a door refusal:
//!
//! - `key_grant_recipient_not_seat`: `sub` is not on the room's roster at the
//!   heads the row names (`refs.head`; the Kernel's `seat::members_at_row`,
//!   read off the PRESENTED row, whose seat facts a bare `load_row` lacks).
//!   At `self` the only voice is the person whose content it is (`owner`).
//! - `key_grant_key_not_of_voice`: `recipient_key` is not a live key of that
//!   voice in the row's causal past (the Kernel's `seat::person_at` at the
//!   row: the person whose self roster, or the voice whose room-key roster,
//!   has the key live there; [`seats::key_of_voice_at`]). A seated key of no
//!   roster (an agent, a node) is its own voice: its one key is itself. The
//!   grant CITES the heads of the voice's key roster (`refs.also.cites`, the
//!   Constitution's ruling of 2026-12-07; read them with
//!   [`seats::wrap_set_to`]), so the key's seating is in its past; a rostered
//!   key cited by no such head is `key_grant_key_not_of_voice`.
//!
//! A third leg reads the SIGNER (CC 3.1.3 `key_grant`, "sealer-only"; CC
//! 4.4.3.16, "only the minter grants its own epochs"): a proven voice (a key)
//! of the row must speak for the content's WRITER (the author of the row that
//! sealed its address; where none is held the reading waits), or for the
//! stream's `owner`, or be the epoch's `minter` seated at the row's heads. A row that fails it is
//! `key_grant_signer_not_sealer`: held, concluding nothing.
//!
//! v63.4.0 (CC 2.4.1.1, CC 3.3.2) -- that voice must also still COUNT on the
//! row: a key that ended itself (its own revocation, a rotation) signs for no
//! one on a row its end reaches, also where the row names roster heads from
//! before the end (the Kernel's end rule). Whose key a key is is read in the
//! grant's own past: a device removed from the list later, or at the same
//! time, leaves what it granted standing.
//!
//! Grants in the earlier shape (no `recipient_key`) are not read
//! ([`GrantReading::EarlierShape`]): they are re-issued.
//!
//! Who decides what: the Kernel decides (`key_grant::concludes`, v63.4.0).
//! Persist presents the rows and maps the answer.

mod whole_room;

pub use whole_room::{grantable_all, GrantRecipient, GrantSigner, MintToGrant, RoomGrants};

use super::rows::{self, Loaded};
use super::seats::{self, AskError};
use crate::federation::edition2::names::RowId;
use crate::federation::FederationDirectory;
use crate::present::k5::key_grant::{concludes, Axis, By, KeyGrant, Sealed, WaitOn};
use crate::present::k5::seat::Obj;
use crate::present::key_grant::GrantView;
use crate::present::kind::text_of;
use crate::present::{Key, PRow};
use ciris_verify_core::cde::Value;
use std::collections::{BTreeMap, BTreeSet};

/// The void token of a grant whose `sub` is not a seated voice.
pub const KEY_GRANT_RECIPIENT_NOT_SEAT: &str = "key_grant_recipient_not_seat";

/// The void token of a grant whose `recipient_key` is not a live key of its
/// voice.
pub const KEY_GRANT_KEY_NOT_OF_VOICE: &str = "key_grant_key_not_of_voice";

/// The void token of a grant no proven voice of which speaks for its sealer.
pub const KEY_GRANT_SIGNER_NOT_SEALER: &str = "key_grant_signer_not_sealer";

/// Which arm of the reading concluded a grant (CC 4.4.3.16).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConcludedBy {
    /// The sealer's arm: the blob's writer (content, stream) or the epoch's
    /// minter.
    Sealer,
    /// The holder's forward (epoch axis): the author's voice holds a
    /// concluded grant of the mint, named under the forward's cites. Carries
    /// the entitling row the chain starts from: the sealer-concluded row at
    /// its root.
    Holder {
        /// The sealer-concluded grant at the chain's root.
        entitling: RowId,
    },
}

/// What a held key-grant row is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GrantReading {
    /// The row concludes: `voice` is a seated voice of its placement and
    /// `key` a live key of it in the row's past. The wrap is to `key`.
    Concludes {
        /// The row's `sub`.
        voice: Key,
        /// The row's `recipient_key`.
        key: Key,
        /// Which arm concluded it.
        by: ConcludedBy,
    },
    /// `key_grant_recipient_not_seat`: concludes nothing.
    NotSeat,
    /// `key_grant_key_not_of_voice`: concludes nothing.
    KeyNotOfVoice,
    /// `key_grant_signer_not_sealer` (CC 3.1.3, 4.4.3.16): the row's proven
    /// voices do not speak for its sealer (the owner of the content or stream;
    /// the epoch's minter, seated at the row): concludes nothing.
    NotSealer,
    /// A content grant whose sealed blob has no sealing row held here: the
    /// reading WAITS on the content (the sealer is the writer of the row that
    /// sealed `at_rest_sha256`, CC 4.4.3.16). It concludes nothing, projects
    /// nothing, and is read again when the sealing row lands.
    AwaitsContent {
        /// The `at_rest_sha256` the grant is of.
        address: [u8; 32],
    },
    /// A grant of the earlier shape (no `recipient_key`): not read.
    EarlierShape,
    /// Not a held key-grant row.
    NotAGrant,
}

impl GrantReading {
    /// The void token, where the reading is a void.
    #[must_use]
    pub fn void_token(&self) -> Option<&'static str> {
        match self {
            Self::NotSeat => Some(KEY_GRANT_RECIPIENT_NOT_SEAT),
            Self::KeyNotOfVoice => Some(KEY_GRANT_KEY_NOT_OF_VOICE),
            Self::NotSealer => Some(KEY_GRANT_SIGNER_NOT_SEALER),
            _ => None,
        }
    }
}

/// **Does the held key-grant row `row` conclude?** ([`GrantReading`]).
///
/// # Errors
/// [`AskError`]: a wait on rows not held (the room, the rosters, the row's
/// past), or a room the Kernel does not answer for.
pub async fn grant_reading<D>(dir: &D, row: &RowId) -> Result<GrantReading, AskError>
where
    D: FederationDirectory + ?Sized,
{
    match rows::load_row(dir, row).await? {
        Loaded::Row(p) => grant_reading_of(dir, &p).await,
        _ => Ok(GrantReading::NotAGrant),
    }
}

/// May a member who HOLDS an epoch wrap it to another key of its OWN voice?
/// Shipped `true` (CC 4.4.3.16, the Constitution session's ruling): the
/// holder's forward ([`holder_forwards`]) is the second arm of the epoch
/// check. The epoch axis only: nothing extends it to `content` or `stream`.
/// One line turns it off; the witnesses run under both settings.
pub const HOLDER_MAY_FORWARD: bool = true;

/// [`grant_reading`] of a row already loaded.
///
/// On the stream axis the reading judges the signer against the `owner` the
/// row names; the binding of that owner to the stream is not yet readable, so
/// no reader may take a concluding stream grant as "this key holds stream X".
///
/// One fold decides the three legs (the voice is seated, the key is the
/// voice's, the row's proven voice speaks for its SEALER); the sealer leg
/// reads the same room fold the other two do and adds no second one.
///
/// # Errors
/// As [`grant_reading`].
pub async fn grant_reading_of<D>(dir: &D, p: &PRow) -> Result<GrantReading, AskError>
where
    D: FederationDirectory + ?Sized,
{
    reading_with(dir, p, HOLDER_MAY_FORWARD).await
}

/// [`grant_reading_of`] with the holder's forward switched by `forward`.
///
/// v63.4.0 (CC 3.3.2) -- the Kernel's one verdict (`key_grant::concludes`)
/// over the rows of the room, of every key the grant names or is signed by,
/// of the grants it cites, and of the rows that sealed its address.
#[doc(hidden)]
pub async fn reading_with<D>(dir: &D, p: &PRow, forward: bool) -> Result<GrantReading, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let (axis, key, group) = match shape_of(p) {
        Ok(shape) => shape,
        Err(reading) => return Ok(reading),
    };
    let mut rows_in: Vec<RowId> = vec![p.id];
    let mut keys: Vec<Key> = keys_named(p);
    let mut complete = true;

    // A forward: the grants its cites reach. Each is presented; which of them
    // carries it is the Kernel's.
    if axis == Axis::Epoch {
        let mut seen: BTreeSet<RowId> = BTreeSet::from([p.id]);
        let mut todo = cites_of(p);
        while let Some(id) = todo.pop() {
            if !seen.insert(id) {
                continue;
            }
            if seen.len() > CITED_GRANTS_CAP {
                complete = false;
                break;
            }
            let Loaded::Row(c) = rows::load_row(dir, &id).await? else {
                continue;
            };
            if mint_named(&c) != mint_named(p) || c.sub != p.sub {
                continue;
            }
            rows_in.push(id);
            keys.extend(keys_named(&c));
            todo.extend(cites_of(&c));
        }
    }

    // A content grant: the rows that sealed its address.
    let at_rest = if axis == Axis::Content {
        match p
            .payload
            .as_ref()
            .and_then(super::content_grants::content_sha)
        {
            Some(a) => Some(a),
            None => return Ok(GrantReading::NotSealer),
        }
    } else {
        None
    };
    let mut sealing: BTreeMap<RowId, Option<String>> = BTreeMap::new();
    let mut unheld: Vec<RowId> = Vec::new();
    if let Some(address) = at_rest {
        for hex_id in dir.disclosure_seal_rows_at(&address).await? {
            let Some(id) = hex::decode(&hex_id)
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
                .map(RowId)
            else {
                continue;
            };
            let Loaded::Row(r) = rows::load_row(dir, &id).await? else {
                unheld.push(id);
                continue;
            };
            let family = r
                .payload
                .as_ref()
                .filter(|x| text_of(x, "cohort_scope") == Some("family"))
                .and_then(|x| text_of(x, "family_id"))
                .map(str::to_owned);
            keys.push(r.signer.clone());
            keys.extend(r.author.clone());
            sealing.insert(id, family);
        }
        if sealing.is_empty() {
            return if unheld.is_empty() {
                Ok(GrantReading::AwaitsContent { address })
            } else {
                Err(waiting(unheld))
            };
        }
        rows_in.extend(sealing.keys().copied());
    }

    keys.sort();
    keys.dedup();
    let gid = group.as_deref().and_then(seats::group_id32);
    let (presented, room) = seats::presented_for_grant(dir, gid.as_ref(), rows_in, keys).await?;
    let set = with_grant_views(&presented, group.as_deref(), room, &sealing, at_rest);
    let placed = |id: &RowId| match sealing.get(id) {
        Some(Some(f)) => {
            object_of(f, group.as_deref(), room).map_or(Sealed::Refused, Sealed::Placed)
        }
        _ => Sealed::Refused,
    };
    let law = set.law();
    // Everything the Kernel is told beside the rows: which rows sealed the
    // address and where, the group the row names and its founding row, and
    // whether every cited grant was gathered.
    let question = format!(
        "grant {:+?} {sealing:+?} {group:?} {room:+?} {complete}",
        p.id
    );
    let answer = set.kept(&question, || {
        set.read(|c, spec| concludes(c, law, spec, &p.id, &placed, complete, None, None))
    });
    reading_of_answer(p, &key, &answer, forward, unheld)
}

/// The Kernel's answer to a grant as this module states it. `unheld`: the
/// sealing rows of a content grant that are not held.
fn reading_of_answer(
    p: &PRow,
    key: &Key,
    answer: &KeyGrant<RowId, [u8; 32]>,
    forward: bool,
    unheld: Vec<RowId>,
) -> Result<GrantReading, AskError> {
    let nothing = |token: &str| match token {
        KEY_GRANT_RECIPIENT_NOT_SEAT => GrantReading::NotSeat,
        KEY_GRANT_KEY_NOT_OF_VOICE => GrantReading::KeyNotOfVoice,
        _ => GrantReading::NotSealer,
    };
    let held = |by| GrantReading::Concludes {
        voice: p.sub.clone(),
        key: key.clone(),
        by,
    };
    match answer.clone() {
        KeyGrant::NotAGrant => Ok(GrantReading::NotAGrant),
        KeyGrant::Concludes(By::Sealer) => Ok(held(ConcludedBy::Sealer)),
        KeyGrant::Concludes(By::Forward(entitling)) if forward => {
            Ok(held(ConcludedBy::Holder { entitling }))
        }
        KeyGrant::Concludes(By::Forward(_)) => Ok(GrantReading::NotSealer),
        // A sealing row not held might name this owner.
        KeyGrant::ConcludesNothing(KEY_GRANT_SIGNER_NOT_SEALER) if !unheld.is_empty() => {
            Err(waiting(unheld))
        }
        KeyGrant::ConcludesNothing(t) => Ok(nothing(t)),
        // With the forward off, a row only a forward would need is not waited
        // on.
        KeyGrant::Waits(WaitOn::Row(x)) if !forward && cites_of(p).contains(&x) => {
            Ok(GrantReading::NotSealer)
        }
        KeyGrant::Waits(WaitOn::Row(x)) => Err(waiting(vec![x])),
        KeyGrant::Waits(WaitOn::Sealing(address)) => Ok(GrantReading::AwaitsContent { address }),
        KeyGrant::Waits(WaitOn::Incomplete) => Err(waiting(Vec::new())),
    }
}

/// A grant row's axis, the key it wraps to and the group it is placed in
/// (`None` at self scope), or why it is none.
fn shape_of(p: &PRow) -> Result<(Axis, Key, Option<String>), GrantReading> {
    let payload = p.payload.as_ref().ok_or(GrantReading::NotAGrant)?;
    let axis = axis_of(payload).ok_or(GrantReading::NotAGrant)?;
    let key = text_of(payload, "recipient_key")
        .map(str::to_owned)
        .ok_or(GrantReading::EarlierShape)?;
    let group = match text_of(payload, "cohort_scope") {
        Some("self") => None,
        Some(_) => {
            let g = text_of(payload, "community_id")
                .or_else(|| text_of(payload, "family_id"))
                .filter(|g| seats::group_id32(g).is_some())
                .ok_or(GrantReading::NotSeat)?;
            // The mint's identity and its index read `community`; the room
            // read here is the placement's. They are one id, or the row
            // concludes nothing.
            if axis == Axis::Epoch && text_of(payload, "community") != Some(g) {
                return Err(GrantReading::NotSealer);
            }
            Some(g.to_owned())
        }
        None => return Err(GrantReading::NotSeat),
    };
    Ok((axis, key, group))
}

/// A group named by its id: the grant's own `group` by its founding row, any
/// other by its id (it is only compared with another naming of itself).
fn object_of(name: &str, group: Option<&str>, room: Option<RowId>) -> Option<Obj<RowId, Key>> {
    if Some(name) == group {
        return room.map(Obj::Row);
    }
    match seats::group_id32(name) {
        Some(g) => Some(Obj::Row(RowId(g))),
        None => Some(Obj::Key(name.to_owned())),
    }
}

/// `presented`, every grant row and every row of `sealing` with its key-grant
/// view on it. `address`: the content the rows of `sealing` sealed.
fn with_grant_views(
    presented: &seats::Presented,
    group: Option<&str>,
    room: Option<RowId>,
    sealing: &BTreeMap<RowId, Option<String>>,
    address: Option<[u8; 32]>,
) -> seats::Presented {
    let object = |name: &str| object_of(name, group, room);
    presented.mapped(|r| {
        let sealed = sealing.contains_key(&r.id);
        let grant = r.payload.as_ref().and_then(axis_of);
        if !sealed && grant.is_none() {
            return;
        }
        let text = |m: &str| r.payload.as_ref().and_then(|x| text_of(x, m));
        let at_rest = r
            .payload
            .as_ref()
            .and_then(super::content_grants::content_sha);
        r.grant = Some(Box::new(GrantView {
            axis: grant,
            recipient_key: text("recipient_key").map(str::to_owned),
            owner: text("owner").and_then(object),
            room: text("community_id")
                .or_else(|| text("family_id"))
                .filter(|_| text("cohort_scope") != Some("self"))
                .and_then(object),
            minter: text("minter").map(str::to_owned),
            epoch: match r.payload.as_ref().and_then(|x| x.get_text("epoch")) {
                Some(Value::Uint(e)) => *e,
                _ => 0,
            },
            at_rest,
            cites: cites_of(r),
            seals: address.filter(|_| sealed),
        }));
    })
}

fn waiting(lacks: Vec<RowId>) -> AskError {
    AskError::Waiting {
        lacks,
        not_presentable: Vec::new(),
    }
}

/// The axis a payload's dimension names, where it is a key grant's.
fn axis_of(payload: &Value) -> Option<Axis> {
    match text_of(payload, "dimension")? {
        "key_grant:epoch:v1" => Some(Axis::Epoch),
        "key_grant:content:v1" => Some(Axis::Content),
        "key_grant:stream:v1" => Some(Axis::Stream),
        _ => None,
    }
}

fn cites_of(p: &PRow) -> Vec<RowId> {
    p.refs
        .iter()
        .filter(|n| n.role == "also:cites")
        .map(|n| n.row)
        .collect()
}

/// Every key a grant is signed by or names: whose key each is is read from
/// their own lists.
fn keys_named(p: &PRow) -> Vec<Key> {
    let mut out: Vec<Key> = p.voices.iter().map(|v| v.key.clone()).collect();
    out.push(p.sub.clone());
    if let Some(x) = p.payload.as_ref() {
        for m in ["recipient_key", "minter", "owner"] {
            out.extend(
                text_of(x, m)
                    .filter(|k| seats::group_id32(k).is_none())
                    .map(str::to_owned),
            );
        }
    }
    out
}

/// How many grants a forward's cites are followed over; past it the reading
/// waits.
const CITED_GRANTS_CAP: usize = 256;

/// The `key_grant:{axis}` family id, as rows are stored under it.
pub(crate) fn grant_family() -> Option<&'static str> {
    static F: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    F.get_or_init(|| crate::federation::edition2::emit::family_of_dimension("key_grant:epoch:v1"))
        .as_deref()
}

static UNREADABLE_GRANT_ROWS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// How many held grant rows a walk ([`concluded_grants_to`], [`unreached`])
/// has skipped in this process because their reading failed other than by
/// waiting (a room with rival founders, an undecidable fold): one such row
/// concludes nothing and must not fail the walk for every other row.
#[must_use]
pub fn unreadable_grant_rows() -> u64 {
    UNREADABLE_GRANT_ROWS.load(std::sync::atomic::Ordering::Relaxed)
}

/// Count one held grant row a walk went on without ([`unreadable_grant_rows`]).
fn count_unreadable() {
    UNREADABLE_GRANT_ROWS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// **The grants to `voice` that conclude** (CC rc23 3.3.2): every held
/// `key_grant:*` row whose `sub` is `voice` (the indexed read by family and
/// `sub`), kept where [`grant_reading_of`] reads `Concludes`, as `(row, the
/// key the wrap is made to)`. A node installs the ones whose key is its own.
/// A row whose reading waits is left out (it is not yet a grant).
///
/// ORDER (a guarantee): every row the sealer's arm concluded comes before any
/// row the holder's forward concluded, then by row id, so an installer that
/// takes the first row reaching a key takes the sealer's. Use
/// [`concluded_grants_to_waiting`] for the arm of each.
///
/// # Errors
/// A storage failure ([`is_storage_failure`]). A row whose reading fails
/// other than by waiting is skipped, counted ([`unreadable_grant_rows`]) and
/// reported by [`concluded_grants_to_waiting`].
pub async fn concluded_grants_to<D>(dir: &D, voice: &Key) -> Result<Vec<(RowId, Key)>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(concluded_grants_to_waiting(dir, voice, HOLDER_MAY_FORWARD)
        .await?
        .held
        .into_iter()
        .map(|(id, key, _)| (id, key))
        .collect())
}

/// What [`concluded_grants_to_waiting`] found (v62.8.0).
#[derive(Clone, Debug, Default)]
pub struct GrantsHeld {
    /// The concluding grants, `(row, the key the wrap is made to, the arm
    /// that concluded it)`. Every sealer-concluded row comes before any
    /// holder-concluded row, then by row id.
    pub held: Vec<(RowId, Key, ConcludedBy)>,
    /// Rows whose reading waits: not yet a grant, and not absent either.
    pub waiting: Vec<RowId>,
    /// Rows the Kernel could not judge (rivals, undecided, ...), with a
    /// token: the fold went on without them.
    pub failed: Vec<(RowId, &'static str)>,
}

/// The token a per-row judgement error is reported under.
#[must_use]
pub fn failure_token(e: &AskError) -> &'static str {
    match e {
        AskError::Rivals(_) => "rivals",
        AskError::Undecided { .. } | AskError::UndecidedAt { .. } => "undecided",
        AskError::Present { .. } => "present",
        AskError::NoRoom => "no_room",
        AskError::Law(_) => "law",
        AskError::Gather(g) => rows_failure_token(g),
        _ => "error",
    }
}

/// The token a per-row gather error is reported under.
#[must_use]
pub fn rows_failure_token(e: &rows::Error) -> &'static str {
    match e {
        rows::Error::Undecodable { .. } => "undecodable",
        rows::Error::NotARowStatement => "not_a_row",
        rows::Error::LaneLimit { .. } => "lane_limit",
        rows::Error::PastLimit { .. } => "past_limit",
        _ => "error",
    }
}

/// Whether the error is a STORAGE failure (a directory read) rather than a judgement about one row or room.
#[must_use]
pub fn is_storage_failure(e: &AskError) -> bool {
    matches!(
        e,
        AskError::Directory(_) | AskError::Gather(rows::Error::Directory(_))
    )
}

/// [`concluded_grants_to`], and the rows whose reading waits or fails
/// (v62.8.0): a grant that waits is not yet a grant, and is not absent
/// either. Only a storage failure is an error.
///
/// # Errors
/// A row read, or a storage failure.
pub async fn concluded_grants_to_waiting<D>(
    dir: &D,
    voice: &Key,
    forward: bool,
) -> Result<GrantsHeld, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = GrantsHeld::default();
    let Some(family) = grant_family() else {
        return Ok(out);
    };
    for id in rows::rows_about_in_family(dir, family, voice).await? {
        let Loaded::Row(p) = rows::load_row(dir, &id).await? else {
            continue;
        };
        match reading_with(dir, &p, forward).await {
            Ok(GrantReading::Concludes { key, by, .. }) => out.held.push((id, key, by)),
            Ok(_) => {}
            Err(AskError::Waiting {
                lacks,
                not_presentable,
            }) => {
                out.waiting.push(id);
                out.waiting.extend(lacks);
                out.waiting
                    .extend(not_presentable.into_iter().map(|(i, _)| i));
            }
            Err(e) if is_storage_failure(&e) => return Err(e),
            Err(e) => {
                count_unreadable();
                out.failed.push((id, failure_token(&e)));
            }
        }
    }
    out.held.sort_by(|a, b| {
        let rank = |c: &ConcludedBy| u8::from(!matches!(c, ConcludedBy::Sealer));
        (rank(&a.2), a.0).cmp(&(rank(&b.2), b.0))
    });
    Ok(out)
}

/// **The keys a mint has not reached** (CC 4.4.3.22: a mint reached key K
/// exactly when a row of the mint names K in `recipient_key`; only rows that
/// conclude count). The room's wrap set as grants state it
/// ([`seats::ConcludedRoom::wrap_to`]) less every key a concluding
/// `key_grant:epoch:v1` row of `(community, minter, epoch)` names: the
/// minter's work list, at an admission (the current epoch) and in the sweep
/// that re-grants earlier-shape mints (every live epoch). The mint's rows are
/// one indexed read ([`crate::federation::edition2::store::mint_address`]);
/// a row held before the index is read too, and its members are checked.
///
/// This is who LACKS the mint, not who may have it: grant from [`grantable`].
///
/// # Errors
/// As [`seats::concluded_room`]; a row read.
pub async fn unreached<D>(
    dir: &D,
    community: &str,
    minter: &Key,
    epoch: u64,
) -> Result<Vec<seats::WrapTo>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let Some(gid) = seats::group_id32(community) else {
        return Ok(Vec::new());
    };
    let wrap = seats::concluded_room(dir, &gid).await?.wrap_to();
    let r = unreached_among(dir, community, minter, epoch, wrap, HOLDER_MAY_FORWARD).await?;
    // The earlier answer: a grant that waits reached nothing yet.
    let mut all = r.unreached;
    all.extend(r.pending);
    Ok(all)
}

/// v63.4.0 (CC 4.4.3.16, CC 4.4.3.22) -- **whether the mint `(community,
/// minter, epoch)` may be granted to a voice that does not hold it yet**: it is
/// the minter's newest, and it covers every removal of the room (the Kernel's
/// `epoch::mint_covers` over `seat::room_removals`). After a removal the
/// newest mint is closed: the minter mints the next epoch first, and a new
/// member is granted that one. A device removed from a member who stays is a
/// removal here too. Only rows of the mint that conclude are read, so nobody
/// else's row closes or opens it.
///
/// v63.8.0 -- and nobody has it who may not have the room's key now
/// ([`went_outside`]): a mint is closed by where its key went too, whichever way
/// that key lost its place.
///
/// # Errors
/// As [`seats::concluded_room`]; [`AskError::Waiting`] naming a row the
/// answer needs.
pub async fn mint_is_open<D>(
    dir: &D,
    community: &str,
    minter: &Key,
    epoch: u64,
) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let (Some(gid), Some(family)) = (seats::group_id32(community), grant_family()) else {
        return Ok(false);
    };
    let mut later: BTreeSet<Key> = BTreeSet::new();
    for id in dir
        .edition2_rows_authored_in_family(family, minter)
        .await
        .map_err(|e| AskError::Directory(Box::new(e)))?
    {
        let Loaded::Row(p) = rows::load_row(dir, &id).await? else {
            continue;
        };
        if let Some((c, m, e)) = mint_named(&p) {
            if c == community && m == *minter && e > epoch {
                later.extend(p.voices.iter().map(|v| v.key.clone()));
            }
        }
    }
    let address = crate::federation::edition2::store::mint_address(community, minter, epoch);
    let mut mint: Vec<MintRow> = Vec::new();
    let mut given: Vec<PRow> = Vec::new();
    for id in rows::rows_at_address(dir, family, &address).await? {
        let Loaded::Row(p) = rows::load_row(dir, &id).await? else {
            continue;
        };
        let named = mint_named(&p);
        if named != Some((community.to_owned(), minter.clone(), epoch)) {
            continue;
        }
        let reading = match grant_reading_of(dir, &p).await {
            // Another member's row naming the mint cannot hold the minter's
            // answer up; the minter's own row that waits does.
            Err(AskError::Waiting { .. }) if !p.voices.iter().any(|v| v.key == *minter) => continue,
            r => r?,
        };
        if let GrantReading::Concludes { by, .. } = &reading {
            if *by == ConcludedBy::Sealer {
                mint.push(MintRow {
                    id,
                    community: community.to_owned(),
                    minter: minter.clone(),
                    epoch,
                });
            }
            given.push(*p);
        } else if wrapped_by(&p, minter) {
            given.push(*p);
        }
    }
    let cr = seats::concluded_room_with(dir, &gid, mint.iter().map(|m| m.id).collect()).await?;
    let wrap = cr.wrap_to();
    // A later mint is one a key that may have the room's key now has made: the
    // rows of a key that was taken off make none.
    if wrap.iter().any(|w| later.contains(&w.key)) || went_outside(given.iter(), &wrap) {
        return Ok(false);
    }
    let removals = cr.removals().to_vec();
    let mints = crate::present::k5::epoch::Mint {
        minter: minter.clone(),
        epoch,
        rows: mint.iter().collect(),
    };
    cr.ask(|c, _, _| {
        let past = |a: &RowId, b: &RowId| -> Result<bool, RowId> {
            let x = c.g.idx(a).ok_or(*a)?;
            let y = c.g.idx(b).ok_or(*b)?;
            Ok(c.g.in_past(x, y))
        };
        crate::present::k5::epoch::mint_covers(&past, &mints, &removals)
    })
    .map_err(|w| AskError::Waiting {
        lacks: vec![w],
        not_presentable: Vec::new(),
    })
}

/// Whether the minter's own first key signed the grant row: it wrapped the
/// mint's key to the recipient, whatever became of the row.
fn wrapped_by(p: &PRow, minter: &Key) -> bool {
    p.voices.iter().any(|v| v.key == *minter)
}

/// Whether one of `given`, the rows by which the mint's key went to somebody
/// (those that conclude, and those the minter itself signed), names a key that
/// `wrap`, the keys that may have the room's key now, does not list, or is signed
/// by one: whoever gives the key has it. What is sealed under that mint is read
/// by somebody who has left, or by a device that was taken off its person's
/// list. A row whose recipient cannot be read is taken for one that went outside.
/// A row of anybody else that names the mint is not among them, and closes
/// nothing. The rule is CC 4.4.3.22's ("a mint reached a key exactly when a row of
/// the mint names that key in `recipient_key`"), and goes to the Kernel with its
/// next release.
fn went_outside<'p>(mut given: impl Iterator<Item = &'p PRow>, wrap: &[seats::WrapTo]) -> bool {
    let out = |k: &str| wrap.iter().all(|w| w.key != k);
    given.any(|p| {
        let to = p.payload.as_ref().and_then(|x| text_of(x, "recipient_key"));
        to.is_none_or(out) || p.voices.iter().any(|v| out(&v.key))
    })
}

/// The `(community, minter, epoch)` an epoch grant row names.
pub(crate) fn mint_named(p: &PRow) -> Option<(String, Key, u64)> {
    let payload = p.payload.as_ref()?;
    if text_of(payload, "dimension") != Some("key_grant:epoch:v1") {
        return None;
    }
    let Value::Uint(epoch) = payload.get_text("epoch")? else {
        return None;
    };
    Some((
        text_of(payload, "community")?.to_owned(),
        text_of(payload, "minter")?.to_owned(),
        *epoch,
    ))
}

/// An epoch grant as `epoch::EpochGrant` reads it.
struct MintRow {
    id: RowId,
    community: String,
    minter: Key,
    epoch: u64,
}

impl crate::present::k5::epoch::EpochGrant for MintRow {
    type Id = RowId;
    type Group = String;
    type Key = Key;
    fn id(&self) -> &RowId {
        &self.id
    }
    fn community(&self) -> &String {
        &self.community
    }
    fn minter(&self) -> &Key {
        &self.minter
    }
    fn epoch(&self) -> u64 {
        self.epoch
    }
}

/// v63.4.0 (CC 4.4.3.16: a new member is granted "the current epoch's key ...
/// and no earlier epoch's") -- **the keys the mint may be granted to now**.
/// [`unreached`] says who lacks it; a host that grants from that list hands
/// a new member every old epoch. This is the list to grant from: an unreached
/// key whose voice already holds the mint by another key (a member's new
/// device), and any unreached key while the mint is open ([`mint_is_open`]).
///
/// # Errors
/// As [`unreached`] and [`mint_is_open`].
pub async fn grantable<D>(
    dir: &D,
    community: &str,
    minter: &Key,
    epoch: u64,
) -> Result<MintReading, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let Some(gid) = seats::group_id32(community) else {
        return Ok(MintReading::default());
    };
    let wrap = seats::concluded_room(dir, &gid).await?.wrap_to();
    let mut r = unreached_among(
        dir,
        community,
        minter,
        epoch,
        wrap.clone(),
        HOLDER_MAY_FORWARD,
    )
    .await?;
    let holding = r.voices_holding(&wrap);
    if r.unreached.iter().any(|w| !holding.contains(&w.voice))
        && !mint_is_open(dir, community, minter, epoch).await?
    {
        r.unreached.retain(|w| holding.contains(&w.voice));
    }
    Ok(r)
}

/// What [`unreached_among`] found.
#[derive(Clone, Debug, Default)]
pub struct MintReading {
    /// The wrap set less every key a concluding row of the mint names and
    /// every key whose grant waits.
    pub unreached: Vec<seats::WrapTo>,
    /// Keys a grant row of the mint names whose reading waits: not reached,
    /// not owed (the minter would wrap them twice).
    pub pending: Vec<seats::WrapTo>,
    /// The rows those readings wait on.
    pub waiting: Vec<RowId>,
    /// Grant rows the Kernel could not judge (rivals, undecided, ...): their
    /// keys are neither reached nor owed.
    pub failed: Vec<(RowId, &'static str)>,
}

impl MintReading {
    /// Of `wrap`, the voices that hold the mint through a key it reached.
    pub(crate) fn voices_holding(&self, wrap: &[seats::WrapTo]) -> std::collections::BTreeSet<Key> {
        let not: std::collections::BTreeSet<&Key> = self
            .unreached
            .iter()
            .chain(self.pending.iter())
            .map(|w| &w.key)
            .collect();
        wrap.iter()
            .filter(|w| !not.contains(&w.key))
            .map(|w| w.voice.clone())
            .collect()
    }
}

/// v62.8.0 — [`unreached`] over a wrap set the caller already folded (one
/// fold of the room per call), reporting the grants whose reading waits.
///
/// # Errors
/// A row read, or a reading that fails other than by waiting.
pub async fn unreached_among<D>(
    dir: &D,
    community: &str,
    minter: &Key,
    epoch: u64,
    wrap: Vec<seats::WrapTo>,
    forward: bool,
) -> Result<MintReading, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let Some(family) = grant_family() else {
        return Ok(MintReading {
            unreached: wrap,
            ..MintReading::default()
        });
    };
    let address = crate::federation::edition2::store::mint_address(community, minter, epoch);
    let mut grants: Vec<PRow> = Vec::new();
    for id in rows::rows_at_address(dir, family, &address).await? {
        let Loaded::Row(p) = rows::load_row(dir, &id).await? else {
            continue;
        };
        let Some(payload) = p.payload.as_ref() else {
            continue;
        };
        if text_of(payload, "community") == Some(community)
            && text_of(payload, "minter") == Some(minter.as_str())
            && payload.get_text("epoch") == Some(&ciris_verify_core::cde::Value::Uint(epoch))
        {
            grants.push(*p);
        }
    }
    unreached_of(dir, minter, &grants, wrap, forward, None).await
}

/// [`unreached_among`], the mint's rows loaded by the caller. With `among`,
/// the readings are taken from it, and a row to a key outside `wrap` is not
/// read: it changes neither who is reached nor who is owed among them.
async fn unreached_of<D>(
    dir: &D,
    minter: &Key,
    grants: &[PRow],
    wrap: Vec<seats::WrapTo>,
    forward: bool,
    among: Option<&whole_room::Judge<'_>>,
) -> Result<MintReading, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut reached: std::collections::BTreeSet<Key> = std::collections::BTreeSet::new();
    let mut pending_keys: std::collections::BTreeSet<Key> = std::collections::BTreeSet::new();
    let mut waiting = Vec::new();
    let mut failed = Vec::new();
    for p in grants {
        let (id, Some(payload)) = (p.id, p.payload.as_ref()) else {
            continue;
        };
        if among.is_some() && !whole_room::names_one_of(p, &wrap) {
            continue;
        }
        // The ONE reading decides REACHED: a mint row counts only where it
        // concludes, and the sealer leg inside it requires the minter (or,
        // with the holder arm on, the recipient's own voice). A row that
        // does not conclude reaches nothing.
        //
        // PENDING (a row that is not yet decided) is claimed only by a row
        // the minter's own key signed (a proven key of the row IS the
        // minter): a member's row naming the mint cannot hide a key from the
        // minter's list by waiting or failing. A minter's device row that
        // waits is not recognised here (that needs the room fold the wait is
        // for), so its key stays owed until the row concludes: owed, never
        // hidden.
        let minter_signed = p.voices.iter().any(|v| v.key == *minter);
        let reading = match among {
            Some(j) => j.reading(dir, p, forward).await,
            None => reading_with(dir, p, forward).await,
        };
        match reading {
            Ok(GrantReading::Concludes { key, .. }) => {
                reached.insert(key);
            }
            Ok(_) => {}
            Err(AskError::Waiting {
                lacks,
                not_presentable,
            }) => {
                if minter_signed {
                    waiting.push(id);
                    waiting.extend(lacks);
                    waiting.extend(not_presentable.into_iter().map(|(i, _)| i));
                    if let Some(k) = text_of(payload, "recipient_key") {
                        pending_keys.insert(k.to_owned());
                    }
                }
            }
            Err(e) if is_storage_failure(&e) => return Err(e),
            Err(e) => {
                count_unreadable();
                failed.push((id, failure_token(&e)));
                if minter_signed {
                    if let Some(k) = text_of(payload, "recipient_key") {
                        pending_keys.insert(k.to_owned());
                    }
                }
            }
        }
    }
    let (mut unreached, mut pending) = (Vec::new(), Vec::new());
    for w in wrap {
        if reached.contains(&w.key) {
            continue;
        }
        if pending_keys.contains(&w.key) {
            pending.push(w);
        } else {
            unreached.push(w);
        }
    }
    Ok(MintReading {
        unreached,
        pending,
        waiting,
        failed,
    })
}
