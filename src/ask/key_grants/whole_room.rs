//! v63.6.0 (CIRISServer#1121) — **whom a device may give which mints of a room
//! now**, for every mint it holds, in one call. A host that asked mint by mint
//! read the room once and every grant once for each of them, and again after
//! every row that came.
//!
//! The rule is [`super::grantable`]'s, mint by mint, and nothing else is
//! decided here. What makes the one call cheap:
//!
//! - a mint that is not its minter's newest is closed to a voice that does not
//!   hold it, so it can only go to a further key of a voice that has another
//!   one: its grants to voices of one key are not read;
//! - every grant is asked over ONE set, the room with all of them, and not
//!   each over a set of its own. The Kernel's answers are defined over the
//!   rows held, so the larger set is the more complete reading (Kernel session,
//!   2026-12-25). Where that set cannot be read as one, each grant is asked
//!   alone, as [`super::reading_with`] does;
//! - the whole answer is kept for the rows it was read over (the room, the
//!   grants of the mints asked, the key lanes they name). While none of these
//!   changes the next call reads nothing again.

use std::collections::{BTreeMap, BTreeSet};

use super::{
    cites_of, grant_family, is_storage_failure, keys_named, mint_is_open, mint_named,
    reading_of_answer, reading_with, shape_of, text_of, unreached_of, waiting, went_outside,
    with_grant_views, wrapped_by, ConcludedBy, GrantReading, MintRow, CITED_GRANTS_CAP,
    HOLDER_MAY_FORWARD,
};
use crate::ask::rows::{self, Loaded};
use crate::ask::seats::{self, AskError, WrapTo};
use crate::federation::edition2::names::RowId;
use crate::federation::FederationDirectory;
use crate::present::k5::epoch::{mint_covers, Mint};
use crate::present::k5::key_grant::{concludes, By, KeyGrant, Sealed};
use crate::present::k5::seat::{room_removals, Obj, Seats};
use crate::present::{Key, PRow};

/// The device that would sign the grants: its key, and the voice it is seated
/// under in the room.
#[derive(Clone, Copy, Debug)]
pub struct GrantSigner<'a> {
    /// The seated voice.
    pub voice: &'a Key,
    /// The key that signs.
    pub key: &'a Key,
}

/// One key a mint may be granted to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantRecipient {
    /// The voice, the key, and the heads to cite.
    pub to: WrapTo,
    /// The key's `kem_xwing_pubkey`, from its held `key:record`. `None`: no
    /// concluded record of the key held here states one.
    pub kem_xwing_pubkey: Option<Vec<u8>>,
    /// The roster head the grant names in `refs.head`. The recipient and the
    /// minter must be members AT that head (CC 4.4.3.16, as the Kernel reads
    /// it: a cite seats nobody), so where the room has several heads it
    /// depends on the recipient; of those that serve, the least row id.
    /// `None`: the heads held here do not seat both, not even together. No
    /// grant to this key can conclude yet: send none.
    pub head: Option<RowId>,
    /// v63.7.0 (CC 2.6.1.4; CIRISServer#1124) — the further heads the grant
    /// names in `refs.further_heads`: empty where one head seats both; else all
    /// the room's other heads, for a grant is read at the roster its heads give
    /// together. Two people admitted at one moment, over one head, are seated
    /// at no single one.
    pub further_heads: Vec<RowId>,
    /// What the grant cites beside `head` (`refs.also.cites`, with
    /// `to.roster_heads` and the signer's): the room's other heads, and every
    /// removal no head has in its past. Without them the mint would not cover
    /// a removal.
    pub cite: Vec<RowId>,
}

/// One mint with somebody to give it to, or one that could not be decided.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MintToGrant {
    /// The minter.
    pub minter: Key,
    /// The epoch.
    pub epoch: u64,
    /// The keys it may be granted to now. For another voice's mint, only
    /// further keys of the signer's own voice (the holder's forward).
    pub to: Vec<GrantRecipient>,
    /// For another voice's mint: the concluded grant of it to the signer's
    /// voice, which a forward cites. `None` for the signer's own mint, and
    /// where no such grant concludes: then it is not the signer's to forward.
    pub entitling: Option<RowId>,
    /// Keys a held grant names whose reading waits: not reached, not owed.
    pub pending: Vec<WrapTo>,
    /// The rows this mint's answer waits on.
    pub waiting: Vec<RowId>,
    /// What could not be judged: a grant row, or the mint itself (`None`),
    /// with the reason's fixed name.
    pub failed: Vec<(Option<RowId>, &'static str)>,
}

/// The answer of [`grantable_all`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoomGrants {
    /// Whether the signer's key is a live key of its voice in the room. Where
    /// it is not, `mints` is empty: nothing it signed would conclude.
    pub signer_seated: bool,
    /// The heads that seat the signer's key, cited by what it signs.
    pub signer_roster_heads: Vec<RowId>,
    /// The signer's newest mint among those asked about can reach nobody new
    /// any more: make the next one BEFORE sealing anything. So where it does
    /// not cover a removal of the room, and where grants of it are written and
    /// none concludes (nobody could read what is sealed under it). `false`
    /// while a grant of it waits or could not be judged, for a mint of which no
    /// grant is written yet (so for somebody alone in a room), and where the
    /// voice has a newer mint that was not asked about.
    pub mint_next: bool,
    /// The highest epoch of this room any held grant row of the signer's voice
    /// names, concluded or not. The next mint's number is above it, and above
    /// every one the key store holds: a store put back from an older copy may
    /// know less than the rows do.
    pub newest_by_rows: Option<u64>,
    /// The mints with somebody to give them to, or that wait, in the order
    /// asked. A mint that is not here has nobody to be given to now.
    pub mints: Vec<MintToGrant>,
}

/// **Whom may `signer` give which of the mints `held` of the room
/// `community`?** For every `(minter, epoch)` of `held`, the answer of
/// [`super::grantable`], with what a grant row has to state. A mint that
/// cannot be decided is marked and does not fail the others.
///
/// One case goes beyond `grantable`, which does not know who asks: the
/// signer's own newest mint of which it has written no grant yet may go to
/// every key of the room, its own included. That is how a new mint gets its
/// first grants.
///
/// That rests on the new key never having left the device, which the caller
/// keeps true (the Kernel session, 2026-12-25):
/// - a grant row is STORED before anything of it is sent;
/// - in a store restored from a copy, or for a mint copied from another device,
///   grants that did go out may be missing: drop such a mint and make another;
/// - the answer is taken when the grants are signed, and asked again where a
///   removal arrived before the last of them was stored;
/// - a mint with no rows has no number yet: reuse it, or discard its key before
///   making another. Two keys under one number read as one mint. A number of
///   which a grant went out is never used again, concluded or not.
///
/// # Errors
/// As [`seats::concluded_room`] for the room itself; a storage failure.
pub async fn grantable_all<D>(
    dir: &D,
    community: &str,
    held: &[(Key, u64)],
    signer: GrantSigner<'_>,
) -> Result<RoomGrants, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let (Some(gid), Some(family)) = (seats::group_id32(community), grant_family()) else {
        return Ok(RoomGrants::default());
    };
    let mut seen: BTreeSet<&(Key, u64)> = BTreeSet::new();
    let held: Vec<&(Key, u64)> = held.iter().filter(|m| seen.insert(m)).collect();

    // Each minter's epochs, read as `mint_is_open` reads them: from every row it
    // signed, concluded or not; and per epoch the keys that signed for it.
    let mut newest: BTreeMap<&Key, u64> = BTreeMap::new();
    let mut made_by: BTreeMap<&Key, BTreeMap<u64, BTreeSet<Key>>> = BTreeMap::new();
    let minters = held.iter().map(|m| &m.0).chain([signer.voice]);
    for minter in minters.collect::<BTreeSet<_>>() {
        for id in dir
            .edition2_rows_authored_in_family(family, minter)
            .await
            .map_err(|e| AskError::Directory(Box::new(e)))?
        {
            if let Loaded::Row(p) = rows::load_row(dir, &id).await? {
                if let Some((c, m, e)) = mint_named(&p) {
                    if c == community && m == *minter {
                        let n = newest.entry(minter).or_insert(e);
                        *n = (*n).max(e);
                        let by = made_by.entry(minter).or_default().entry(e).or_default();
                        by.extend(p.voices.iter().map(|v| v.key.clone()));
                    }
                }
            }
        }
    }
    let mut grants: Vec<Vec<PRow>> = Vec::with_capacity(held.len());
    for (minter, epoch) in held.iter().map(|m| (&m.0, m.1)) {
        let address = crate::federation::edition2::store::mint_address(community, minter, epoch);
        let mut of = Vec::new();
        for id in rows::rows_at_address(dir, family, &address).await? {
            if let Loaded::Row(p) = rows::load_row(dir, &id).await? {
                if mint_named(&p) == Some((community.to_owned(), minter.clone(), epoch)) {
                    of.push(*p);
                }
            }
        }
        grants.push(of);
    }

    // Everything the readings below gather, gathered once: while it is the
    // same, so is the answer. Where it cannot be gathered as one, nothing is
    // kept and each mint answers for itself.
    let all: Vec<&PRow> = grants.iter().flatten().collect();
    let mut keys: Vec<Key> = all.iter().flat_map(|p| keys_named(p)).collect();
    keys.extend([signer.voice.clone(), signer.key.clone()]);
    keys.sort();
    keys.dedup();
    let ids: Vec<RowId> = all.iter().map(|p| p.id).collect();
    let (set, over) = match seats::presented_for_grant(dir, Some(&gid), ids, keys).await {
        Ok((p, room)) => {
            let over = p.fingerprint();
            (room.map(|r| (p, r)), over)
        }
        Err(e) if is_storage_failure(&e) => return Err(e),
        Err(_) => (None, None),
    };
    let question = format!("grantable_all {community:?} {held:?} {made_by:?} {signer:?}");
    if let Some(kept) = seats::kept_answer::<RoomGrants>(over, &question) {
        return Ok((*kept).clone());
    }

    let cr = seats::concluded_room(dir, &gid).await?;
    let wrap = cr.wrap_to();
    // v63.8.0 — whether one of the minter's keys now has made a later mint. Rows
    // of a key that was taken off make none: a removed device could name the next
    // number, and its person's other devices would go on under the key it holds,
    // waiting for a mint that never comes.
    let later = |minter: &Key, epoch: u64| {
        made_by.get(minter).is_some_and(|m| {
            m.range(epoch.saturating_add(1)..)
                .any(|(e, by)| *e > epoch && by.iter().any(|k| wrap.iter().any(|w| w.key == *k)))
        })
    };
    let me = wrap
        .iter()
        .find(|w| w.voice == *signer.voice && w.key == *signer.key);
    let mut out = RoomGrants {
        signer_seated: me.is_some(),
        signer_roster_heads: me.map(|w| w.roster_heads.clone()).unwrap_or_default(),
        mint_next: false,
        newest_by_rows: newest.get(signer.voice).copied(),
        mints: Vec::new(),
    };
    if out.signer_seated {
        let judge = Judge {
            all: set.map(|(p, room)| Answers::read(&p, room, community, &held, &grants)),
            community,
            heads: cr.heads_with_members(),
        };
        for ((minter, epoch), rows) in held.iter().map(|m| (&m.0, m.1)).zip(&grants) {
            let latest = !later(minter, epoch);
            let own = minter == signer.voice;
            let m = one_mint(
                dir, &judge, minter, epoch, latest, own, rows, &wrap, signer, &cr,
            )
            .await?;
            if !(m.to.is_empty() && m.waiting.is_empty() && m.failed.is_empty()) {
                out.mints.push(m);
            }
        }
        let current = held
            .iter()
            .zip(&grants)
            .filter(|(m, _)| m.0 == *signer.voice)
            .max_by_key(|(m, _)| m.1);
        if let Some(((minter, epoch), rows)) = current.map(|(m, r)| (*m, r)) {
            if !later(minter, *epoch) {
                out.mint_next = is_spent(dir, &judge, minter, *epoch, rows, &wrap).await?;
            }
        }
    }
    seats::keep_answer(over, &question, out.clone());
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
async fn one_mint<D>(
    dir: &D,
    judge: &Judge<'_>,
    minter: &Key,
    epoch: u64,
    latest: bool,
    own: bool,
    grants: &[PRow],
    wrap: &[WrapTo],
    signer: GrantSigner<'_>,
    cr: &seats::ConcludedRoom,
) -> Result<MintToGrant, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = MintToGrant {
        minter: minter.clone(),
        epoch,
        to: Vec::new(),
        entitling: None,
        pending: Vec::new(),
        waiting: Vec::new(),
        failed: Vec::new(),
    };
    // Who could be given it at all: anybody while it is the minter's newest,
    // after that only a further key of a voice that has more than one. A
    // forward goes to the signer's own voice.
    let mut keys_of: BTreeMap<&Key, usize> = BTreeMap::new();
    for w in wrap {
        *keys_of.entry(&w.voice).or_default() += 1;
    }
    let could: Vec<WrapTo> = wrap
        .iter()
        .filter(|w| own || w.voice == *signer.voice)
        .filter(|w| latest || keys_of[&w.voice] > 1)
        .cloned()
        .collect();
    if could.is_empty() {
        return Ok(out);
    }
    // A mint made a moment ago: the minter has written no grant of it, so nobody
    // holds it and there is nothing it could fail to cover. The Kernel reads a
    // mint with no rows as covering nothing, which is about sealing under it;
    // its first grants cite the room's removals, so it covers them from its
    // first row on. Rows of others that name the mint are nothing: a stranger
    // must not close it by writing one.
    let fresh = own && latest && !grants.iter().any(|g| g.author.as_ref() == Some(minter));
    let r = unreached_of(
        dir,
        minter,
        grants,
        could.clone(),
        HOLDER_MAY_FORWARD,
        Some(judge),
    )
    .await?;
    let holding = r.voices_holding(&could);
    let mut to = r.unreached;
    if !fresh && to.iter().any(|w| !holding.contains(&w.voice)) {
        let open = match latest {
            false => false,
            true => match judge.is_open(dir, minter, epoch, grants, wrap).await {
                Ok(open) => open,
                Err(AskError::Waiting {
                    lacks,
                    not_presentable,
                }) => {
                    out.waiting.extend(lacks);
                    out.waiting
                        .extend(not_presentable.into_iter().map(|(i, _)| i));
                    false
                }
                Err(e) if is_storage_failure(&e) => return Err(e),
                Err(e) => {
                    out.failed.push((None, super::failure_token(&e)));
                    false
                }
            },
        };
        if !open {
            to.retain(|w| holding.contains(&w.voice));
        }
    }
    out.pending = r.pending;
    out.waiting.extend(r.waiting);
    out.waiting.sort_unstable();
    out.waiting.dedup();
    out.failed
        .extend(r.failed.into_iter().map(|(id, why)| (Some(id), why)));
    out.to = to
        .into_iter()
        .map(|to| {
            let (head, further_heads, cite) = judge.head_for(&[minter, &to.voice]);
            GrantRecipient {
                kem_xwing_pubkey: cr.kem_xwing_pubkey(&to.key),
                to,
                head,
                further_heads,
                cite,
            }
        })
        .collect();
    if !own && !out.to.is_empty() {
        out.entitling = entitling(dir, judge, grants, signer.voice).await?;
    }
    Ok(out)
}

/// Whether `minter` has written grants of its newest mint and it is closed all
/// the same, for good: somebody has its key who may not have it, or nothing of
/// it waits or is undecided.
async fn is_spent<D>(
    dir: &D,
    judge: &Judge<'_>,
    minter: &Key,
    epoch: u64,
    grants: &[PRow],
    wrap: &[WrapTo],
) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    if judge.went_outside(minter, grants, wrap) {
        return Ok(true);
    }
    let mut written = false;
    for g in grants.iter().filter(|g| g.author.as_ref() == Some(minter)) {
        written = true;
        match judge.reading(dir, g, HOLDER_MAY_FORWARD).await {
            Ok(_) => {}
            Err(e) if is_storage_failure(&e) => return Err(e),
            Err(_) => return Ok(false),
        }
    }
    if !written {
        return Ok(false);
    }
    match judge.is_open(dir, minter, epoch, grants, wrap).await {
        Ok(open) => Ok(!open),
        Err(e) if is_storage_failure(&e) => Err(e),
        Err(_) => Ok(false),
    }
}

/// The concluded grant among `grants` that a forward by `voice` cites: the
/// minter's before a holder's, then the least row id.
async fn entitling<D>(
    dir: &D,
    judge: &Judge<'_>,
    grants: &[PRow],
    voice: &Key,
) -> Result<Option<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut best: Option<(bool, RowId)> = None;
    for p in grants.iter().filter(|p| p.sub == *voice) {
        match judge.reading(dir, p, HOLDER_MAY_FORWARD).await {
            Ok(GrantReading::Concludes { by, .. }) => {
                let c = (!matches!(by, ConcludedBy::Sealer), p.id);
                best = Some(best.map_or(c, |b| b.min(c)));
            }
            Err(e) if is_storage_failure(&e) => return Err(e),
            _ => {}
        }
    }
    Ok(best.map(|b| b.1))
}

/// The Kernel's answers over the room and all the grants asked about, read in
/// one conclusion.
struct Answers {
    grants: BTreeMap<RowId, KeyGrant<RowId, [u8; 32]>>,
    /// Per mint, whether it covers the room's removals; `Err`: it waits.
    covers: BTreeMap<(Key, u64), Result<bool, RowId>>,
}

impl Answers {
    fn read(
        p: &seats::Presented,
        room: RowId,
        community: &str,
        held: &[&(Key, u64)],
        grants: &[Vec<PRow>],
    ) -> Self {
        let set = with_grant_views(p, Some(community), Some(room), &BTreeMap::new(), None);
        let law = set.law();
        // No sealing row is among these: an epoch grant has none.
        let placed = |_: &RowId| Sealed::Refused;
        set.read(|c, spec| {
            let removals = {
                let seats = Seats::new(c, law, spec, None);
                room_removals(&seats, &Obj::Row(room))
            };
            let past = |a: &RowId, b: &RowId| -> Result<bool, RowId> {
                let x = c.g.idx(a).ok_or(*a)?;
                let y = c.g.idx(b).ok_or(*b)?;
                Ok(c.g.in_past(x, y))
            };
            let (mut answers, mut covers) = (BTreeMap::new(), BTreeMap::new());
            for ((minter, epoch), rows) in held.iter().map(|m| (&m.0, m.1)).zip(grants) {
                let mut mint: Vec<MintRow> = Vec::new();
                for g in rows {
                    if shape_of(g).is_err() {
                        continue;
                    }
                    let whole = cites_followed(g, rows);
                    let a = concludes(c, law, spec, &g.id, &placed, whole, None, None);
                    if a == KeyGrant::Concludes(By::Sealer) {
                        mint.push(MintRow {
                            id: g.id,
                            community: community.to_owned(),
                            minter: minter.clone(),
                            epoch,
                        });
                    }
                    answers.insert(g.id, a);
                }
                let mint = Mint {
                    minter: minter.clone(),
                    epoch,
                    rows: mint.iter().collect(),
                };
                let covered = mint_covers(&past, &mint, &removals);
                covers.insert((minter.clone(), epoch), covered);
            }
            Answers {
                grants: answers,
                covers,
            }
        })
    }
}

/// Whether every grant of the mint that `g`'s cites reach is within the bound
/// a reading follows ([`CITED_GRANTS_CAP`]). `rows`: every held grant of it.
fn cites_followed(g: &PRow, rows: &[PRow]) -> bool {
    let mut seen: BTreeSet<RowId> = BTreeSet::from([g.id]);
    let mut todo = cites_of(g);
    while let Some(id) = todo.pop() {
        if !seen.insert(id) {
            continue;
        }
        if seen.len() > CITED_GRANTS_CAP {
            return false;
        }
        if let Some(c) = rows.iter().find(|r| r.id == id && r.sub == g.sub) {
            todo.extend(cites_of(c));
        }
    }
    true
}

/// How the grants of one call are read: from the one set, where it could be
/// read, else each by itself.
pub(super) struct Judge<'a> {
    all: Option<Answers>,
    community: &'a str,
    /// [`seats::ConcludedRoom::heads_with_members`].
    heads: seats::HeadsWithMembers,
}

impl Judge<'_> {
    /// The least head at which every one of `voices` is seated; where there is
    /// none, all the heads if they seat them together, the least first. And what
    /// a grant naming them cites.
    fn head_for(&self, voices: &[&Key]) -> (Option<RowId>, Vec<RowId>, Vec<RowId>) {
        let seats::HeadsWithMembers {
            heads,
            together,
            left,
        } = &self.heads;
        let head = heads
            .iter()
            .find(|(_, at)| voices.iter().all(|v| at.contains(*v)))
            .map(|h| h.0);
        if head.is_none() && voices.iter().all(|v| together.contains(*v)) {
            let mut all = heads.iter().map(|h| h.0);
            let least = all.next();
            return (least, all.collect(), left.clone());
        }
        let all = heads.iter().map(|h| h.0).chain(left.iter().copied());
        let mut cite: Vec<RowId> = all.filter(|r| Some(*r) != head).collect();
        cite.sort_unstable();
        (head, Vec::new(), cite)
    }

    /// The reading of the epoch grant `p`.
    pub(super) async fn reading<D>(
        &self,
        dir: &D,
        p: &PRow,
        forward: bool,
    ) -> Result<GrantReading, AskError>
    where
        D: FederationDirectory + ?Sized,
    {
        let Some(answer) = self.all.as_ref().and_then(|a| a.grants.get(&p.id)) else {
            return reading_with(dir, p, forward).await;
        };
        match shape_of(p) {
            Ok((_, key, _)) => reading_of_answer(p, &key, answer, forward, Vec::new()),
            Err(reading) => Ok(reading),
        }
    }

    /// [`went_outside`] over `grants`, the held rows of the mint. A row that
    /// still waits says nothing yet: the key it names may be on a list whose
    /// change has not arrived. Where the grants could not be read together each
    /// mint is asked by itself ([`mint_is_open`]), and this answers nothing.
    fn went_outside(&self, minter: &Key, grants: &[PRow], wrap: &[WrapTo]) -> bool {
        let counts = |g: &PRow| {
            let answer = self.all.as_ref().and_then(|a| a.grants.get(&g.id));
            match answer {
                Some(KeyGrant::Concludes(_)) => true,
                Some(KeyGrant::Waits(_)) | None => false,
                Some(_) => wrapped_by(g, minter),
            }
        };
        went_outside(grants.iter().filter(|g| counts(g)), wrap)
    }

    /// Whether the minter's NEWEST mint is open: it covers every removal, and
    /// nobody has its key who may not have the room's key now.
    async fn is_open<D>(
        &self,
        dir: &D,
        minter: &Key,
        epoch: u64,
        grants: &[PRow],
        wrap: &[WrapTo],
    ) -> Result<bool, AskError>
    where
        D: FederationDirectory + ?Sized,
    {
        if self.went_outside(minter, grants, wrap) {
            return Ok(false);
        }
        let of = (minter.clone(), epoch);
        match self.all.as_ref().and_then(|a| a.covers.get(&of)) {
            Some(Ok(open)) => Ok(*open),
            Some(Err(row)) => Err(waiting(vec![*row])),
            None => mint_is_open(dir, self.community, minter, epoch).await,
        }
    }
}

/// Whether a grant row names one of `wrap`'s keys.
pub(super) fn names_one_of(p: &PRow, wrap: &[WrapTo]) -> bool {
    p.payload
        .as_ref()
        .and_then(|x| text_of(x, "recipient_key"))
        .is_some_and(|k| wrap.iter().any(|w| w.key == k))
}
