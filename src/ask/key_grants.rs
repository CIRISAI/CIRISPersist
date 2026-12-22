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
//! before the end ([`seats::keys_counting_at_row`], the Kernel's end rule).
//!
//! Grants in the earlier shape (no `recipient_key`) are not read
//! ([`GrantReading::EarlierShape`]): they are re-issued.
//!
//! Who decides what: the Kernel decides who is seated at a row's heads
//! (`seat::members_at_row`) and whose key a key is at a row
//! (`seat::person_at`, `seat::author_person_at`); persist compares the row's
//! two names to those answers.

use super::rows::{self, Loaded};
use super::seats::{self, AskError};
use crate::federation::edition2::names::RowId;
use crate::federation::FederationDirectory;
use crate::present::k5::seat::{self as kseat, Obj};
use crate::present::k5::Wait;
use crate::present::kind::text_of;
use crate::present::{Key, PRow};
use ciris_verify_core::cde::Value;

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
#[doc(hidden)]
pub async fn reading_with<D>(dir: &D, p: &PRow, forward: bool) -> Result<GrantReading, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let core = core_reading(dir, p).await?;
    if forward && core.reading == GrantReading::NotSealer && core.author_is_sub {
        if let Some(entitling) = holder_forwards(dir, p).await? {
            if let Some(key) = p.payload.as_ref().and_then(|x| text_of(x, "recipient_key")) {
                return Ok(GrantReading::Concludes {
                    voice: p.sub.clone(),
                    key: key.to_owned(),
                    by: ConcludedBy::Holder { entitling },
                });
            }
        }
    }
    Ok(core.reading)
}

/// What the one reading found: the verdict, and whether a proven voice of the
/// row speaks for the row's `sub` (the holder's forward needs it).
struct Core {
    reading: GrantReading,
    author_is_sub: bool,
}

impl Core {
    fn of(reading: GrantReading) -> Self {
        Self {
            reading,
            author_is_sub: false,
        }
    }
}

async fn core_reading<D>(dir: &D, p: &PRow) -> Result<Core, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let Some(payload) = p.payload.as_ref() else {
        return Ok(Core::of(GrantReading::NotAGrant));
    };
    let Some(dimension) = text_of(payload, "dimension").filter(|d| d.starts_with("key_grant:"))
    else {
        return Ok(Core::of(GrantReading::NotAGrant));
    };
    let Some(key) = text_of(payload, "recipient_key").map(str::to_owned) else {
        return Ok(Core::of(GrantReading::EarlierShape));
    };
    let epoch_axis = dimension == "key_grant:epoch:v1";
    let content_axis = dimension == "key_grant:content:v1";
    let stream_axis = dimension == "key_grant:stream:v1";
    let owner_axis = content_axis || stream_axis;
    // v63.4.0 (CC 3.3.2, CC 2.4.1.1): only a proven key that still counts on
    // this row by the Kernel's end rule speaks for anyone in the legs below.
    let proven: Vec<Key> = p.voices.iter().map(|v| v.key.clone()).collect();
    let counting = seats::keys_counting_at_row(dir, &proven, &p.id).await?;
    let signers: Vec<Key> = proven
        .into_iter()
        .filter(|k| counting.contains(k))
        .collect();
    let voice = p.sub.clone();
    let (key_ok, sealer, author_is_sub) = match text_of(payload, "cohort_scope") {
        // At `self` the one voice is the person whose content or stream it is.
        Some("self") => {
            if text_of(payload, "owner") != Some(voice.as_str()) {
                return Ok(Core::of(GrantReading::NotSeat));
            }
            // One fold: the recipient key, then each proven voice of the row
            // that signs as the owner.
            let mut claims = vec![(key.clone(), voice.clone())];
            claims.extend(signers.iter().map(|k| (k.clone(), voice.clone())));
            let said = seats::keys_of_voices_at_row(dir, &claims, &p.id).await?;
            let signed = said.iter().skip(1).any(|b| *b);
            // The stream axis reads the signer as a key of the owner the row
            // names; the content axis reads it against the blob's writer
            // below ([`content_sealer`]).
            (said[0], stream_axis && signed, owner_axis && signed)
        }
        Some(_) => {
            let group = text_of(payload, "community_id").or_else(|| text_of(payload, "family_id"));
            let Some(gid) = group.and_then(seats::group_id32) else {
                return Ok(Core::of(GrantReading::NotSeat));
            };
            // The epoch's mint identity, its `unreached` index and the holder
            // arm all read `community`; the room read here comes from the
            // placement. They must be one id, or the row concludes nothing.
            if epoch_axis && text_of(payload, "community") != group {
                return Ok(Core::of(GrantReading::NotSealer));
            }
            let mint_minter = text_of(payload, "minter").map(str::to_owned);
            match room_reading(
                dir,
                p,
                &gid,
                &voice,
                &key,
                &signers,
                epoch_axis.then_some(mint_minter).flatten(),
            )
            .await?
            {
                None => return Ok(Core::of(GrantReading::NotSeat)),
                Some((false, _, _, _)) => (false, false, false),
                Some((true, in_room_sealer, author_is_sub, member_signed)) => {
                    let sealer = if epoch_axis {
                        in_room_sealer
                    } else if stream_axis {
                        match text_of(payload, "owner") {
                            Some(owner) if Some(owner) == group => member_signed,
                            Some(owner) => {
                                let owner = owner.to_owned();
                                let claims: Vec<(Key, Key)> =
                                    signers.iter().map(|k| (k.clone(), owner.clone())).collect();
                                seats::keys_of_voices_at_row(dir, &claims, &p.id)
                                    .await?
                                    .into_iter()
                                    .any(|b| b)
                            }
                            None => false,
                        }
                    } else {
                        false
                    };
                    (true, sealer, author_is_sub)
                }
            }
        }
        None => return Ok(Core::of(GrantReading::NotSeat)),
    };
    if key_ok && content_axis {
        match content_sealer(dir, p, payload, &signers).await? {
            Owned::Writer => {}
            Owned::Not => {
                return Ok(Core::of(GrantReading::NotSealer));
            }
            Owned::Awaits(address) => {
                return Ok(Core::of(GrantReading::AwaitsContent { address }));
            }
        }
    }
    let sealer = sealer || (key_ok && content_axis);
    let reading = if !key_ok {
        GrantReading::KeyNotOfVoice
    } else if !sealer {
        GrantReading::NotSealer
    } else {
        GrantReading::Concludes {
            voice,
            key,
            by: ConcludedBy::Sealer,
        }
    };
    Ok(Core {
        reading,
        author_is_sub,
    })
}

/// The content leg's answer.
enum Owned {
    /// A proven key of the row is a key of the blob's writer.
    Writer,
    /// It is not: concludes nothing.
    Not,
    /// No sealing row is held for the address: wait on the content.
    Awaits([u8; 32]),
}

/// **The sealer of a content grant is the blob's writer** (CC 4.4.3.16 /
/// 4.4.5): the identity that authored the row that sealed `at_rest_sha256`
/// (`disclosure_seals`, one indexed read). The grant's `owner` is a claim and
/// binds nothing alone: it must equal that writer or the cohort id the sealing
/// row is placed in, AND a proven key of the grant row must be a key of the
/// writer at the grant row (any of the writer's devices; another seated member
/// is not). Several sealing rows for one address (different authors) conclude
/// for a signer who authored any one of them. None held: wait.
async fn content_sealer<D>(
    dir: &D,
    p: &PRow,
    payload: &Value,
    signers: &[Key],
) -> Result<Owned, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let Some(address) = super::content_grants::content_sha(payload) else {
        return Ok(Owned::Not);
    };
    let Some(owner) = text_of(payload, "owner") else {
        return Ok(Owned::Not);
    };
    let sealing = dir.disclosure_seal_rows_at(&address).await?;
    if sealing.is_empty() {
        return Ok(Owned::Awaits(address));
    }
    let mut lacks = Vec::new();
    let mut claims: Vec<(Key, Key)> = Vec::new();
    for hex_id in sealing {
        let Some(id) = hex::decode(&hex_id)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
            .map(RowId)
        else {
            continue;
        };
        let sealed = match rows::load_row(dir, &id).await? {
            Loaded::Row(r) => r,
            _ => {
                lacks.push(id);
                continue;
            }
        };
        // The writer: the person the sealing row's signer belongs to; a key
        // of no person (an agent, a node) is its own identity.
        let writer = seats::person_of_key(dir, &sealed.signer, crate::ask::seats::Reader::Everyone)
            .await?
            .unwrap_or_else(|| sealed.signer.clone());
        let placed = sealed
            .payload
            .as_ref()
            .filter(|x| text_of(x, "cohort_scope") == Some("family"))
            .and_then(|x| text_of(x, "family_id"));
        if owner == writer || Some(owner) == placed {
            claims.extend(signers.iter().map(|k| (k.clone(), writer.clone())));
        }
    }
    if claims.is_empty() {
        // Every sealing row that was held names another owner; a sealing row
        // not yet held might name this one.
        return if lacks.is_empty() {
            Ok(Owned::Not)
        } else {
            Err(AskError::Waiting {
                lacks,
                not_presentable: Vec::new(),
            })
        };
    }
    let said = seats::keys_of_voices_at_row(dir, &claims, &p.id).await?;
    Ok(if said.into_iter().any(|b| b) {
        Owned::Writer
    } else {
        Owned::Not
    })
}

/// A grant at a room (family or community, identity or private): `None` where
/// the voice is not on the room's roster at the heads the row names (the
/// Kernel's `seat::members_at_row`), else `(the key is the voice's in the
/// row's past, the epoch sealer leg, a proven voice of the row speaks for the
/// voice, a proven key is a key of a seated member)`. The epoch sealer leg is read here, off the same fold: `minter`
/// (given on the epoch axis) is seated at the row's heads and a proven voice
/// of the row signed as it ([`seats::key_of_voice_at`]).
async fn room_reading<D>(
    dir: &D,
    p: &PRow,
    gid: &seats::GroupId32,
    voice: &Key,
    key: &Key,
    signers: &[Key],
    minter: Option<Key>,
) -> Result<Option<(bool, bool, bool, bool)>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let id = p.id;
    let cr = seats::concluded_room_with(dir, gid, vec![id]).await?;
    let room: Obj<RowId, Key> = Obj::Row(cr.room());
    let read = cr.ask(|c, spec, law| {
        let seated = kseat::members_at_row(c, law, spec, &id, &room)?;
        let x = c.g.idx(&id).ok_or(Wait(id))?;
        if !seated.contains(voice) {
            return Ok(None);
        }
        let key_ok = seats::key_of_voice_at(c, x, law, spec, key, voice);
        let speaks = |who: &Key| {
            signers
                .iter()
                .any(|k| seats::key_of_voice_at(c, x, law, spec, k, who))
        };
        let sealer = minter.as_ref().is_some_and(|m| {
            // The minter is the minting key itself (a device key of no
            // roster of its own) or a voice a proven key speaks for.
            (signers.iter().any(|k| k == m) || speaks(m))
                && seated
                    .iter()
                    .any(|v| v == m || seats::key_of_voice_at(c, x, law, spec, m, v))
        });
        let member_signed = signers.iter().any(|k| {
            seated
                .iter()
                .any(|v| seats::key_of_voice_at(c, x, law, spec, k, v))
        });
        Ok(Some((key_ok, sealer, speaks(voice), member_signed)))
    });
    read.map_err(|w: Wait<RowId>| AskError::Waiting {
        lacks: vec![w.0],
        not_presentable: Vec::new(),
    })
}

/// **The holder's forward** (gated by [`HOLDER_MAY_FORWARD`], called only for
/// an epoch row that passed the seat and key legs and whose proven voice
/// speaks for its `sub`): the forward CITES (`refs.also.cites`) a grant of the
/// same mint `(community, minter, epoch)` to the author's voice (`sub`) that
/// concludes by the MINTER's arm ([`core_reading`]), directly or through the
/// cites of an entitled forward. Nothing the node merely holds entitles.
async fn holder_forwards<D>(dir: &D, p: &PRow) -> Result<Option<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let Some(payload) = p.payload.as_ref() else {
        return Ok(None);
    };
    if text_of(payload, "dimension") != Some("key_grant:epoch:v1") {
        return Ok(None);
    }
    let same_mint = |q: &ciris_verify_core::cde::Value| {
        text_of(q, "dimension") == Some("key_grant:epoch:v1")
            && text_of(q, "community") == text_of(payload, "community")
            && text_of(q, "minter") == text_of(payload, "minter")
            && q.get_text("epoch") == payload.get_text("epoch")
    };
    // Only the rows the forward ITSELF cites are read (never the whole past:
    // a cite is the author's statement of what entitles it, and the read costs
    // the cites, not the history). A cited row is entitling when it is of the
    // same mint, to the author's voice, and concludes by the minter's arm, or
    // is itself a forward entitled the same way (its own cites are followed).
    // A visited set ends cycles; past `FORWARD_DEPTH` hops the reading waits.
    let mut seen: std::collections::BTreeSet<RowId> = std::collections::BTreeSet::from([p.id]);
    let mut level: Vec<PRow> = vec![p.clone()];
    for _ in 0..FORWARD_DEPTH {
        let mut next: Vec<PRow> = Vec::new();
        for row in &level {
            for n in row.refs.iter().filter(|n| n.role == "also:cites") {
                if !seen.insert(n.row) {
                    continue;
                }
                let Loaded::Row(held) = rows::load_row(dir, &n.row).await? else {
                    continue;
                };
                if held.sub != p.sub || !held.payload.as_ref().is_some_and(&same_mint) {
                    continue;
                }
                match core_reading(dir, &held).await {
                    Ok(Core {
                        reading: GrantReading::Concludes { .. },
                        ..
                    }) => return Ok(Some(held.id)),
                    Ok(Core {
                        reading: GrantReading::NotSealer,
                        author_is_sub: true,
                    }) => next.push(*held),
                    Ok(_) | Err(AskError::Waiting { .. }) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        if next.is_empty() {
            return Ok(None);
        }
        level = next;
    }
    Err(AskError::Waiting {
        lacks: Vec::new(),
        not_presentable: Vec::new(),
    })
}

/// How many forwards deep the holder's arm follows cites before it waits.
const FORWARD_DEPTH: usize = 8;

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
                return Ok(false);
            }
        }
    }
    let address = crate::federation::edition2::store::mint_address(community, minter, epoch);
    let mut mint: Vec<MintRow> = Vec::new();
    for id in rows::rows_at_address(dir, family, &address).await? {
        let Loaded::Row(p) = rows::load_row(dir, &id).await? else {
            continue;
        };
        let named = mint_named(&p);
        if named != Some((community.to_owned(), minter.clone(), epoch)) {
            continue;
        }
        if matches!(
            grant_reading_of(dir, &p).await?,
            GrantReading::Concludes {
                by: ConcludedBy::Sealer,
                ..
            }
        ) {
            mint.push(MintRow {
                id,
                community: community.to_owned(),
                minter: minter.clone(),
                epoch,
            });
        }
    }
    let cr = seats::concluded_room_with(dir, &gid, mint.iter().map(|m| m.id).collect()).await?;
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
    let mut reached: std::collections::BTreeSet<Key> = std::collections::BTreeSet::new();
    let mut pending_keys: std::collections::BTreeSet<Key> = std::collections::BTreeSet::new();
    let mut waiting = Vec::new();
    let mut failed = Vec::new();
    for id in rows::rows_at_address(dir, family, &address).await? {
        let Loaded::Row(p) = rows::load_row(dir, &id).await? else {
            continue;
        };
        let Some(payload) = p.payload.as_ref() else {
            continue;
        };
        let of_mint = text_of(payload, "community") == Some(community)
            && text_of(payload, "minter") == Some(minter.as_str())
            && payload.get_text("epoch") == Some(&ciris_verify_core::cde::Value::Uint(epoch));
        if !of_mint {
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
        match reading_with(dir, &p, forward).await {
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
