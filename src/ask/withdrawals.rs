//! v62.0.3 (CC 2.4.1.1, ruling C16) — **is a row withdrawn?** The Kernel's
//! answer (`copy::withdrawn_by`, `withdraws::admits` per withdrawal) over
//! the row and every held `withdraws` / `recants` naming it as its target,
//! with the parties persist can read at v62. Every admitted withdrawal
//! erases (C16: there is no erasure-only subset); the crate decides which
//! withdrawal is admitted, persist only presents.
//!
//! Presented:
//! - **which withdrawals**: one counts while its key speaks for the person it
//!   signs as ([`crate::ask::authority`]), read before any rule; one whose key
//!   does not is left out, and one for which that is not known yet makes the
//!   answer wait where it could count.
//! - **rule 1** (`same_author`): the two keys are keys of one identity: the
//!   `iss` each statement speaks for (a statement's key is a key of its
//!   `iss`, CC 2.6.1.7 step 8), or the same key. Matched by identity, not by
//!   key.
//! - **rule 2** (`subjects`, `same_person`, `not_affiliation`): the keys the
//!   target names in `subject_key_ids`; a key and a key of the same person
//!   (the seat lane's `person_of_key`, or a key whose statements are under
//!   that identity); a signer whose own key record types it `user` or
//!   `agent` (a person's or a keyed agent's key) is not an affiliation's.
//! - **rule 5** (`agent`, `head`, `owner_at_head`): the target's signer is
//!   an `agent` key by its own record; the withdrawal's `refs.head`; the
//!   agent's live owner and binding rows AT that head
//!   ([`crate::ask::seats::live_binding_at_head`], the crate's
//!   `seat::live_binding_at` over the head's own past), passed through.
//! - **the past** (`Past::in_past`): each row's held causal past
//!   (`rows::past_of`); a past that is not complete waits on its least
//!   missing row.
//!
//! - **the kept list** (`withdraws::kept`, CC 2.4.1.1, C24): the Kernel's
//!   table of the family model's `subject_may_withdraw` cell, read through
//!   the target's family and its SELECTORS ([`crate::present::selectors`]:
//!   `act=group`, `leaf=...`), which persist presents and does not judge. It
//!   binds rules 2 to 4 only: a kept-list row is still withdrawn by its
//!   signer (rule 1) and the signer's owner (rule 5). A cell the table
//!   cannot answer reads as kept: fail closed for the named parties.
//!
//! NOT presented (no v62 read yet; such a withdrawal admits nothing here):
//! rule 0's quorum and the target's `additional_scrubs` (rule 0 never reaches
//! a file row); rule 3's proxy chain (`proxy_live`, `competing`) and rule 4's
//! delegate (`delegate_live`, `owner_recovery`), which wait on the
//! Constitution tabling the delegation row. `accountability_record` (which
//! stops rule 5 for a signer's own record) has no slot in the Kernel's
//! `Parties` at 0.6.6.

use crate::ask::authority::{self, Speaks};
use crate::ask::rows::{self, Loaded};
use crate::federation::edition2::emit::{family_of_statement, is_of_target_family};
use crate::federation::edition2::names::RowId;
use crate::federation::FederationDirectory;
use crate::present::k5::copy::{self, Gone};
use crate::present::k5::seat::StatementVoice;
use crate::present::k5::withdraws::{Parties, WithdrawRow};
use crate::present::k5::Wait;
use crate::present::{Id, Key, PRow};
use ciris_verify_core::cde::Value;
use std::collections::{BTreeMap, BTreeSet};

/// What `copy::withdrawn_by` answers for one row.
pub type Withdrawn = Result<Option<Gone<Id>>, Wait<Id>>;

/// The most rows one past is read over.
pub(crate) const PAST_LIMIT: usize = 4096;

/// A row as `withdraws::WithdrawRow` reads it.
#[derive(Clone, Debug)]
struct WRow {
    id: Id,
    signer: Key,
    subjects: Vec<Key>,
    head: Option<Id>,
    agent: bool,
    /// The target's family pattern, so the crate reads the family model's
    /// kept table (`None` on a withdrawal).
    family: Option<String>,
    /// The target's selectors for a per-selector kept cell
    /// ([`crate::present::selectors`]).
    selectors: Vec<String>,
}

impl WithdrawRow for WRow {
    type Id = Id;
    type Key = Key;
    fn id(&self) -> &Id {
        &self.id
    }
    fn signer(&self) -> &Key {
        &self.signer
    }
    fn subjects(&self) -> &[Key] {
        &self.subjects
    }
    fn agent(&self) -> bool {
        self.agent
    }
    fn head(&self) -> Option<&Id> {
        self.head.as_ref()
    }
    fn family(&self) -> Option<&str> {
        self.family.as_deref()
    }
    fn selectors(&self) -> &[String] {
        &self.selectors
    }
}

/// What the Kernel says of the presenting statement of a row.
enum Reading {
    /// The Kernel's answer over the row's own causal past.
    Voice(StatementVoice<Key>),
    /// The row, or a row its past names, is not held: the reading waits.
    NotHeld(Id),
}

impl Reading {
    /// The party the statement speaks for. Every other answer, and a row that
    /// did not conclude, speaks for no one.
    fn party(&self) -> Option<&Key> {
        match self {
            Reading::Voice(StatementVoice::SpeaksFor(p)) => Some(p),
            _ => None,
        }
    }
}

/// Whose word the row `r` is, for what is in the room `room`, or in none.
async fn kernel_voice<D>(dir: &D, r: &PRow, room: Option<&str>) -> Result<Reading, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    use crate::ask::seats::AskError;
    let Some(v) = r.voices.first() else {
        return Ok(Reading::Voice(StatementVoice::NoVoice));
    };
    // An erased row stands in BY ID: its erasure is recorded, so it is held
    // for the causal past, and a voice never depends on its content. The
    // reading then runs over the rows the statement names, minus those.
    let mut dropped: std::collections::BTreeSet<RowId> = std::collections::BTreeSet::new();
    let mut over_names = false;
    let read = loop {
        let res = if over_names {
            let past: Vec<RowId> = r
                .names
                .iter()
                .copied()
                .filter(|n| !dropped.contains(n))
                .collect();
            crate::ask::party::statement_voice_over_past_leaving_out(
                dir,
                past,
                &v.key,
                &v.iss,
                false,
                dropped.clone(),
                room.map(str::to_owned),
            )
            .await
        } else {
            crate::ask::party::statement_voice_in(dir, &r.id, &v.key, &v.iss, false, room).await
        };
        let Err(AskError::Waiting { lacks, .. }) = &res else {
            break res;
        };
        // The row is offered, not held yet: its past is what it names.
        if !over_names && lacks.contains(&r.id) {
            over_names = true;
            continue;
        }
        if !stand_in(dir, r, lacks, &[], &mut dropped).await? {
            break res;
        }
        over_names = true;
    };
    map_read(read, r.id)
}

/// One step over the rows a reading of `r` lacks: a lacked row stands in when
/// it has an erasure record, at ANY depth of the past, or is one of `standing`
/// (a row in the caller's hand) that `r` names directly; it is then `dropped`.
/// `true` where every lacked row stands in and the reading is asked again
/// without them; `false` where it waits.
pub(super) async fn stand_in<D>(
    dir: &D,
    r: &PRow,
    lacks: &[RowId],
    standing: &[RowId],
    dropped: &mut BTreeSet<RowId>,
) -> Result<bool, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut progressed = false;
    for l in lacks {
        if dropped.contains(l) {
            continue;
        }
        if !(r.names.contains(l) && standing.contains(l)) && !erased(dir, l).await? {
            return Ok(false);
        }
        dropped.insert(*l);
        progressed = true;
    }
    Ok(progressed)
}

/// The mapping of one reading: a voice is a voice; a past not held waits; a
/// row read as several crate rows under one id (or one the lane cannot
/// decide) is a MALFORMED reading, a refusal and not missing data, and counts
/// as no one (waiting would never end); any other failure is an error.
fn map_read(
    read: Result<StatementVoice<Key>, crate::ask::seats::AskError>,
    id: RowId,
) -> Result<Reading, rows::Error> {
    use crate::ask::seats::AskError;
    match read {
        Ok(a) => Ok(Reading::Voice(a)),
        Err(AskError::Waiting { lacks, .. }) => {
            Ok(Reading::NotHeld(lacks.first().copied().unwrap_or(id)))
        }
        Err(AskError::Undecided { .. } | AskError::UndecidedAt { .. }) => {
            Ok(Reading::Voice(StatementVoice::NoVoice))
        }
        Err(e) => Err(rows::Error::Directory(Box::new(
            crate::federation::Error::Backend(format!("statement voice: {e}")),
        ))),
    }
}

/// The identity a statement speaks for where the Kernel reads its key as not
/// of its `iss` over the row's own past, from the rows held: a target counts
/// for the `iss` its stored statement names; a withdrawal counts for its `iss`
/// where Verify proves its key a key of it over the held key records and the
/// concluded occurrences (the door's recheck), and for no one otherwise.
/// Replaced by the Kernel's reading of a seating from the rows held.
///
/// v63.10.0 — an occurrence is concluded on the list its identity has in the room `at_room`, or
/// outside any room ([`authority::speaks_for`]).
pub(crate) async fn held_proof_of_iss<D>(
    dir: &D,
    r: &PRow,
    is_target: bool,
    at_room: Option<&str>,
) -> Result<Option<String>, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let Some(v) = r.voices.first() else {
        return Ok(None);
    };
    if is_target {
        return Ok(Some(v.iss.clone()));
    }
    let now_ms = u64::try_from(crate::host::clock::now().timestamp_millis()).unwrap_or(0);
    let dyn_dir = dir.as_dyn_directory();
    let concluded = crate::ask::concluded::SeatsConcluded::of_lists_in(dyn_dir, at_room);
    let proven = matches!(
        // Boxed: the door's re-offer check reads this, and this reads the
        // door (a bounded recursion: a withdrawal is no file row).
        Box::pin(crate::ask::admit::recheck(
            dir,
            &v.statement_id,
            &concluded,
            now_ms
        ))
        .await,
        Ok(crate::ask::admit::Admitted::Kept { .. })
            | Ok(crate::ask::admit::Admitted::Held {
                key_not_yet_of_iss: None,
                waits_on_key: None,
                ..
            })
    );
    Ok(proven.then(|| v.iss.clone()))
}

/// Whether `id` has an ERASURE RECORD: the tombstone the erasure path writes
/// (an attestation-plane purge tombstone) or the kept row stub of a drop. A
/// row merely never held has none.
pub(super) async fn erased<D>(dir: &D, id: &RowId) -> Result<bool, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    use crate::federation::steward_purge::PurgePlane;
    use crate::federation::Error as FErr;
    // A tombstone is written beside the rows.
    rows::note(|n| n.unsettled = true);
    let hexid = id.hex();
    let bad = |e: FErr| rows::Error::Directory(Box::new(e));
    match dir
        .purge_tombstoned(PurgePlane::Attestation.as_str(), &hexid)
        .await
    {
        Ok(Some(_)) => return Ok(true),
        Ok(None) | Err(FErr::Unsupported { .. }) => {}
        Err(e) => return Err(bad(e)),
    }
    match dir.purge_row_stub(&hexid).await {
        Ok(stub) => Ok(stub.is_some()),
        Err(FErr::Unsupported { .. }) => Ok(false),
        Err(e) => Err(bad(e)),
    }
}

/// The family the held row `id` states, read from its own statement; `None`
/// where no statement of it is held.
pub(crate) async fn held_family<D>(dir: &D, id: &RowId) -> Result<Option<String>, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    Ok(dir
        .edition2_voices(id)
        .await
        .map_err(|e| rows::Error::Directory(Box::new(e)))?
        .iter()
        .find_map(|st| family_of_statement(st))
        .map(|(family, _)| family))
}

/// The held `withdraws` / `recants` rows naming `id` as their target, under
/// the target's own family ([`is_of_target_family`]); one that states another
/// family is no withdrawal of it and is not returned. Where `id` is not held
/// its family is not known here: every such row is returned, and the caller
/// that knows the family asks [`is_of_target_family`].
///
/// # Errors
/// A read failure.
pub async fn withdrawals_naming<D>(dir: &D, id: &RowId) -> Result<Vec<PRow>, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut ws = Vec::new();
    let named = dir
        .edition2_rows_naming(id, "target")
        .await
        .map_err(|e| rows::Error::Directory(Box::new(e)))?;
    for w in named {
        if let Loaded::Row(r) = rows::load_row(dir, &w).await? {
            if matches!(r.row_type.as_str(), "withdraws" | "recants") {
                ws.push(*r);
            }
        }
    }
    if !ws.is_empty() {
        if let Some(family) = held_family(dir, id).await? {
            ws.retain(|w| is_of_target_family(&w.row_type, &w.family, &family));
        }
    }
    Ok(ws)
}

/// The Kernel's answer for the held row `target` over the held withdrawals
/// naming it.
///
/// Not for an owner binding: a binding ends by the owner reading
/// (`seats::owner_reading`). Whoever wants to know whether it stands asks that,
/// never `withdrawn_held`.
///
/// # Errors
/// A read failure.
pub async fn withdrawn_held<D>(dir: &D, target: &PRow) -> Result<Withdrawn, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let ws = withdrawals_naming(dir, &target.id).await?;
    withdrawn_over(dir, target, &ws).await
}

/// The keys a row names in `subject_key_ids`.
fn subjects_of(target: &PRow) -> Vec<Key> {
    target
        .payload
        .as_ref()
        .and_then(|p| p.get_text("subject_key_ids"))
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_text)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// The keys whose withdrawal of `target` can count: its author, the keys that
/// signed it, and the subjects it names with the persons they are keys of
/// (`person` maps a subject to its person).
fn may_withdraw_of<'a>(
    target: &'a PRow,
    subjects: &'a [Key],
    person: &'a BTreeMap<Key, Result<Option<Key>, Id>>,
) -> BTreeSet<&'a Key> {
    target
        .author
        .iter()
        .chain([&target.signer])
        .chain(target.voices.iter().map(|v| &v.key))
        .chain(subjects)
        .chain(
            subjects
                .iter()
                .filter_map(|k| person.get(k)?.as_ref().ok()?.as_ref()),
        )
        .collect()
}

/// Whose key `k` is, for something about `target`: asked in the room `target` is placed in, in
/// `Err` what the answer waits on.
async fn person_for<D>(
    dir: &D,
    target: &PRow,
    k: &Key,
) -> Result<Result<Option<Key>, Id>, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let room = crate::ask::seats::room_of_row(target);
    match Box::pin(crate::ask::seats::person_of_key_in(dir, k, room.as_deref())).await {
        Ok(p) => Ok(Ok(p)),
        Err(e) => authority::waits_on(e, target.id).map(Err),
    }
}

/// Whether `w` is by a person who may withdraw `target` (the one rule [`withdrawn_over`] waits
/// by): its author, a key that signed it, or a subject it names. **By** them is what a key signs
/// that is theirs now. In whose name it signs is no answer: a key that was put off their list
/// goes on naming them, and could else hold up every row of theirs with one that never arrives.
///
/// # Errors
/// A read failure.
pub(crate) async fn withdrawal_may_count<D>(
    dir: &D,
    target: &PRow,
    w: &PRow,
) -> Result<bool, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let Ok(Some(by)) = person_for(dir, target, &w.signer).await? else {
        return Ok(false);
    };
    let subjects = subjects_of(target);
    let mut person: BTreeMap<Key, Result<Option<Key>, Id>> = BTreeMap::new();
    for k in &subjects {
        person.insert(k.clone(), person_for(dir, target, k).await?);
    }
    if may_withdraw_of(target, &subjects, &person).contains(&by) {
        return Ok(true);
    }
    // A row that a device signed under its own name is the person's whose list it was on then.
    let Some(v) = target.voices.first().filter(|v| v.iss == v.key) else {
        return Ok(false);
    };
    let room = crate::ask::seats::room_of_row(target);
    let author = authority::author_of(dir, target, &v.key, room.as_deref());
    Ok(Box::pin(author).await? == Ok(Some(by)))
}

/// Whether the past of `w` is not all held: a row it names is absent (and not
/// erased), or held and not presentable.
///
/// # Errors
/// A read failure.
pub(crate) async fn past_not_held<D>(dir: &D, w: &PRow) -> Result<bool, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let past = match rows::past_of(dir, &w.id, PAST_LIMIT).await {
        Ok(p) => p,
        Err(rows::Error::PastLimit { .. }) => return Ok(false),
        Err(e) => return Err(e),
    };
    let mut open = !past.not_presentable.is_empty();
    for l in &past.lacks {
        open = open || !erased(dir, l).await?;
    }
    Ok(open)
}

/// Whether `w` could be the withdrawal, by its owner `by`, of a row an agent's key
/// signed (rule 5): its head is an owner binding in the target's own past, and
/// the owner read at that head is `by`, whose key signed `w`. It
/// could be one, too, while that cannot be told yet: the target's past is not
/// all held, or the owner at a head in it still waits. A head the target's
/// complete past does not hold is no binding the target stands on.
async fn owner_may_count<D>(dir: &D, target: &PRow, w: &PRow, by: &Key) -> Result<bool, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let Some(h) = w.refs.iter().find(|n| n.role == "head").map(|n| n.row) else {
        return Ok(false);
    };
    let mut placed = false;
    let mut open = false;
    for n in &target.names {
        let past = match rows::past_of(dir, n, PAST_LIMIT).await {
            Ok(p) => p,
            // The rule reads no head over a past past the limit.
            Err(rows::Error::PastLimit { .. }) => return Ok(false),
            Err(e) => return Err(e),
        };
        placed |= past.rows.contains_key(&h);
        open |= past.not_presentable.iter().any(|(id, _)| *id == h);
        for l in &past.lacks {
            open = open || !erased(dir, l).await?;
        }
    }
    if !placed {
        return Ok(open);
    }
    match crate::ask::seats::live_binding_at_head(dir, &h, &target.signer).await {
        Ok(Some((owner, rows))) => Ok(rows.contains(&h) && owner == *by),
        // Not told yet, whatever it waits on; a failed read is an error.
        Err(e) => authority::waits_on(e, h).map(|_| true),
        Ok(None) => Ok(false),
    }
}

/// Whether one of `subjects`, the keys the target names, is `party` or a key of
/// it; or of `signer`, the person the withdrawal's own key is of. Each is read
/// by its own person, and where that cannot be read yet by the party's list.
/// `Err` names the row the answer waits on.
async fn speaks_as_a_subject<D>(
    dir: &D,
    target: &PRow,
    subjects: &[Key],
    person: &BTreeMap<Key, Result<Option<Key>, Id>>,
    party: &Key,
    signer: Option<&Key>,
) -> Result<Result<bool, Id>, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut unread = false;
    for n in subjects {
        let is = |k: &Key| k == party || Some(k) == signer;
        match person.get(n) {
            _ if n == party => return Ok(Ok(true)),
            Some(Ok(Some(p))) if is(p) => return Ok(Ok(true)),
            Some(Err(_)) => unread = true,
            _ => {}
        }
    }
    if !unread {
        return Ok(Ok(false));
    }
    let room = crate::ask::seats::room_of_row(target);
    match Box::pin(crate::ask::seats::person_keys_in(
        dir,
        party,
        room.as_deref(),
    ))
    .await
    {
        Ok(keys) => Ok(Ok(subjects.iter().any(|n| keys.contains(n)))),
        Err(e) => authority::waits_on(e, target.id).map(Err),
    }
}

/// The Kernel's answer for `target` (held or only offered) over `ws`, with
/// every party persist can read (see the module). A withdrawal in `ws` that
/// states another family than the target's counts for nothing
/// ([`is_of_target_family`]).
///
/// # Errors
/// A read failure.
pub async fn withdrawn_over<D>(
    dir: &D,
    target: &PRow,
    ws: &[PRow],
) -> Result<Withdrawn, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    Ok(Box::pin(read_over(dir, target, ws))
        .await?
        .map(|r| r.map(|(gone, _)| gone)))
}

/// The parties a withdrawal was read between.
#[derive(Clone, Debug, Default)]
pub(crate) struct Between {
    /// The person the target is of; `None` for a row of no one's.
    pub(crate) target: Option<Key>,
    /// The person each withdrawal that has a voice speaks for.
    pub(crate) by: BTreeMap<Id, Key>,
}

/// [`withdrawn_over`], and the persons it was read between. The decision is
/// logged once ([`crate::ask::verdict_log`]): `withdrawn` for the target.
pub(crate) async fn read_over<D>(
    dir: &D,
    target: &PRow,
    ws: &[PRow],
) -> Result<Result<Option<(Gone<Id>, Between)>, Wait<Id>>, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    use crate::ask::verdict_log::{verdict, verdict_on};
    let read = read_over_unlogged(dir, target, ws).await?;
    match &read {
        Ok(Some((gone, _))) => {
            if crate::ask::verdict_log::enabled() {
                let by: Vec<RowId> = gone.by.keys().copied().collect();
                verdict_on(
                    "withdrawn",
                    Some(&target.id),
                    "counts",
                    "a withdrawal of the row counts",
                    &by,
                    &[],
                );
            }
        }
        Ok(None) => verdict(
            "withdrawn",
            Some(&target.id),
            "no_effect",
            "no withdrawal of the row counts",
            &[],
        ),
        Err(Wait(w)) => verdict(
            "withdrawn",
            Some(&target.id),
            "waits",
            "a row the reading needs is not held",
            std::slice::from_ref(w),
        ),
    }
    Ok(read)
}

async fn read_over_unlogged<D>(
    dir: &D,
    target: &PRow,
    ws: &[PRow],
) -> Result<Result<Option<(Gone<Id>, Between)>, Wait<Id>>, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let ws: Vec<&PRow> = ws
        .iter()
        .filter(|w| is_of_target_family(&w.row_type, &w.family, &target.family))
        .collect();
    // v63.9.0 — a room's record is the word of everybody who signed it, and no one's to take
    // back: whose key is presented as its signer is the least of their statements. What a
    // withdrawal of it can end is its author's own duty, which the seat lane reads (CC
    // 4.5.13).
    if ws.is_empty()
        || target.family == ciris_verify_core::namespace_match::family_id("group:roster")
    {
        return Ok(Ok(None));
    }
    // The target counts for the party the Kernel says its statement speaks for
    // over its own past, never the raw `iss`. Where the Kernel reads the
    // statement's key as not of its `iss` over the row's past, the rows held
    // decide ([`held_proof_of_iss`]). A past not held waits. A target signed
    // under its key's own name is the person's whose list has the key
    // ([`authority::author_of`]).
    let own_name = target.voices.first().filter(|v| v.iss == v.key);
    // Everything here is asked in the room of the target: a withdrawal is placed where its signer
    // likes, and a voice of another room is nobody in this one.
    let room = crate::ask::seats::room_of_row(target);
    let room = room.as_deref();
    let target_party: Option<Key> = match (kernel_voice(dir, target, room).await?, own_name) {
        (Reading::NotHeld(missing), _) => return Ok(Err(Wait(missing))),
        (
            Reading::Voice(StatementVoice::SpeaksFor(_) | StatementVoice::SeatedKeySignsAsItself),
            Some(v),
        ) => match authority::author_of(dir, target, &v.key, room).await? {
            Ok(party) => party,
            Err(missing) => return Ok(Err(Wait(missing))),
        },
        (Reading::Voice(StatementVoice::KidNotOfIss), _) => {
            held_proof_of_iss(dir, target, true, room).await?
        }
        (r, _) => r.party().cloned(),
    };
    let subjects = subjects_of(target);
    // Persons of the subjects and the withdrawals' signers (rule 2); one not
    // told yet names what it waits on.
    let mut person: BTreeMap<Key, Result<Option<Key>, Id>> = BTreeMap::new();
    for k in subjects.iter().chain(ws.iter().map(|w| &w.signer)) {
        if !person.contains_key(k) {
            person.insert(k.clone(), person_for(dir, target, k).await?);
        }
    }
    // Rule 5: is the target's signer an agent key. One record that says so is enough, whatever the
    // key says of itself besides (`seat::agent_keys`).
    let target_identity = target_party
        .clone()
        .unwrap_or_else(|| target.signer.clone());
    let agent = crate::ask::admit::all_identity_types_of(dir, &target_identity)
        .await
        .map_err(|e| rows::Error::Directory(Box::new(e)))?
        .contains("agent");
    // Only a withdrawal that could count waits. The persons who may withdraw
    // this row: its author, the keys that signed it, and the subjects it names
    // with the persons they are keys of; an agent's row may be withdrawn by the
    // agent's owner as well ([`owner_may_count`]). One comparison, by the person
    // whose key signed the withdrawal ([`withdrawal_may_count`]). Any other
    // withdrawal whose past is not held is read as no withdrawal of this row.
    let mut may_withdraw = may_withdraw_of(target, &subjects, &person);
    may_withdraw.extend(&target_party);
    let whose = |w: &PRow| person.get(&w.signer)?.as_ref().ok()?.as_ref();
    // A withdrawal counts while its key speaks for the person
    // ([`authority`]), asked per ROW: two withdrawals by one key can differ. One
    // that cannot be told yet holds up no other: its wait is the answer only
    // where none is admitted.
    let mut wait: Option<Wait<Id>> = None;
    let mut counting: Vec<(&PRow, Key)> = Vec::with_capacity(ws.len());
    let speaks = authority::speak_for_authors(dir, &ws, &[target.id], room).await?;
    for (&w, speaks) in ws.iter().zip(speaks) {
        match speaks {
            Speaks::Yes { party } => counting.push((w, party)),
            Speaks::No => {}
            Speaks::NotYet { waits_on } => {
                let Some(by) = whose(w) else {
                    continue;
                };
                if may_withdraw.contains(by)
                    || (agent && owner_may_count(dir, target, w, by).await?)
                    || speaks_as_a_subject(dir, target, &subjects, &person, by, None)
                        .await?
                        .unwrap_or(true)
                {
                    wait = wait.or(Some(Wait(waits_on)));
                }
            }
        }
    }
    // A signer that a key record of its own types a person's or an agent's, and none an
    // affiliation's.
    let mut not_affiliation: BTreeMap<Key, bool> = BTreeMap::new();
    for (_, party) in &counting {
        if not_affiliation.contains_key(party) {
            continue;
        }
        let types = crate::ask::admit::all_identity_types_of(dir, party)
            .await
            .map_err(|e| rows::Error::Directory(Box::new(e)))?;
        not_affiliation.insert(
            party.clone(),
            (types.contains("user") || types.contains("agent")) && !types.contains("affiliation"),
        );
    }
    // Rule 5: the agent's live owner at each withdrawal's head, read over the
    // head's own past (Kernel K22: `seat::live_binding_at`), passed through.
    // One not told yet names what it waits on.
    type AtHead = Result<Option<(Key, BTreeSet<Id>)>, Id>;
    let mut at_head: BTreeMap<Id, AtHead> = BTreeMap::new();
    if agent {
        for (w, _) in &counting {
            if let Some(h) = w.refs.iter().find(|n| n.role == "head").map(|n| n.row) {
                if let std::collections::btree_map::Entry::Vacant(e) = at_head.entry(h) {
                    let read = match crate::ask::seats::live_binding_at_head(
                        dir,
                        &h,
                        &target.signer,
                    )
                    .await
                    {
                        Ok(read) => Ok(read),
                        Err(e) => Err(authority::waits_on(e, h)?),
                    };
                    e.insert(read);
                }
            }
        }
    }
    // The pasts the rules read: the target's and each withdrawal's.
    let mut pasts: BTreeMap<Id, rows::Past> = BTreeMap::new();
    for r in std::iter::once(target).chain(counting.iter().map(|(w, _)| *w)) {
        match rows::past_of(dir, &r.id, PAST_LIMIT).await {
            Ok(p) => {
                pasts.insert(r.id, p);
            }
            Err(rows::Error::PastLimit { .. }) => {}
            Err(e) => return Err(e),
        }
    }

    let w_target = WRow {
        id: target.id,
        signer: target.signer.clone(),
        subjects: subjects.clone(),
        head: None,
        agent,
        family: Some(crate::present::audience::registry_pattern(&target.family)),
        selectors: crate::present::selectors::selectors_of(target),
    };
    let no_row = |_: &Key, _: &Key| -> Option<Id> { None };
    let no = |_: &Key| false;
    // The kept list is the Kernel's table, read through the target's family
    // and selectors (`withdraws::kept`); persist keeps no list of its own.
    let not_kept = |_: &Id| false;
    let owner_at_head = |head: &Id, a: &Key| -> Option<(Key, BTreeSet<Id>)> {
        if *a != target.signer {
            return None;
        }
        at_head.get(head)?.as_ref().ok()?.clone()
    };
    let past = |a: &Id, b: &Id| -> Result<bool, Id> {
        let Some(p) = pasts.get(b) else {
            return Ok(false);
        };
        if a == b || p.rows.contains_key(a) || p.objects.contains(a) {
            return Ok(true);
        }
        match p.lacks.iter().next() {
            Some(x) => Err(*x),
            None => Ok(false),
        }
    };
    // What each withdrawal is read with, gathered beforehand (the crate asks
    // synchronously): whether its party is a subject's, and the row the owner
    // at its head waits on, where the withdrawal could count by that owner.
    let mut read = Vec::with_capacity(counting.len());
    for (w, party) in &counting {
        let signer = person
            .get(&w.signer)
            .and_then(|p| p.as_ref().ok()?.as_ref());
        let as_subject =
            speaks_as_a_subject(dir, target, &subjects, &person, party, signer).await?;
        let head = w.refs.iter().find(|n| n.role == "head").map(|n| n.row);
        let owner = match head.and_then(|h| at_head.get(&h)?.as_ref().err().copied()) {
            Some(x) if owner_may_count(dir, target, w, party).await? => Some(x),
            _ => None,
        };
        read.push((*w, party, as_subject, owner));
    }
    // The Kernel is asked one withdrawal at a time, because the party a key
    // signs for is read per row: every one it admits is in the answer, and the
    // answer waits only where none is admitted.
    let mut by: BTreeMap<Id, u8> = BTreeMap::new();
    for (w, party, as_subject, owner) in read {
        let same_author = |a: &Key, b: &Key| a == b || target_party.as_ref() == Some(party);
        // The Kernel asks it of a subject and the signer of `w`, whose person is
        // the party `w` was read for.
        let same_person = |n: &Key, s: &Key| n == s || as_subject == Ok(true);
        let not_aff = |_: &Key| not_affiliation.get(party).copied().unwrap_or(false);
        // v63.8.0 — the owner is a person, and any device of theirs signs for
        // them (CC 2.6.1.7). The Kernel compares the owner with the key that
        // signed `w`, so where that key speaks for the owner on `w` it is named.
        let owner_by_a_device = |head: &Id, a: &Key| {
            let (owner, rows) = owner_at_head(head, a)?;
            Some((
                if owner == *party {
                    w.signer.clone()
                } else {
                    owner
                },
                rows,
            ))
        };
        let parties = Parties {
            not_affiliation: &not_aff,
            same_person: &same_person,
            same_author: &same_author,
            proxy_live: &no_row,
            delegate_live: &no_row,
            owner_recovery: &no_row,
            owner_at_head: &owner_by_a_device,
            competing: &no,
            kept: &not_kept,
        };
        let w_row = WRow {
            id: w.id,
            signer: w.signer.clone(),
            subjects: Vec::new(),
            head: w.refs.iter().find(|n| n.role == "head").map(|n| n.row),
            agent: false,
            family: None,
            selectors: Vec::new(),
        };
        match copy::withdrawn_by(&w_target, [&w_row], &past, &parties) {
            Ok(Some(gone)) => by.extend(gone.by),
            Err(x) => wait = wait.or(Some(x)),
            // Not admitted over what could be read: where a reading behind it
            // waits, so does the answer.
            Ok(None) => {
                wait = wait.or(as_subject.err().or(owner).map(Wait));
            }
        }
    }
    let between = Between {
        target: target_party.clone(),
        by: counting.iter().map(|(w, p)| (w.id, p.clone())).collect(),
    };
    Ok(match (by.is_empty(), wait) {
        (false, _) => Ok(Some((Gone { by }, between))),
        (true, Some(x)) => Err(x),
        (true, None) => Ok(None),
    })
}

#[cfg(test)]
mod map_tests {
    use super::*;
    use crate::ask::seats::AskError;

    fn id(n: u8) -> RowId {
        RowId([n; 32])
    }

    /// A malformed reading (several crate rows under one id, or undecided)
    /// counts as no one; it never waits.
    #[test]
    fn an_undecided_row_counts_as_no_one() {
        for e in [
            AskError::Undecided {
                what: "one wire row yields several crate rows under one id (graph.rs)",
            },
            AskError::UndecidedAt {
                what: "one wire row yields several crate rows under one id (graph.rs)",
                row: id(1),
            },
        ] {
            match map_read(Err(e), id(2)).expect("a reading") {
                Reading::Voice(v) => assert_eq!(v.as_str(), "no_voice"),
                Reading::NotHeld(_) => panic!("a malformed reading never waits"),
            }
        }
    }

    /// A past not held waits on the first row lacking; it never counts.
    #[test]
    fn a_past_not_held_waits() {
        let e = AskError::Waiting {
            lacks: vec![id(7)],
            not_presentable: Vec::new(),
        };
        match map_read(Err(e), id(2)).expect("a reading") {
            Reading::NotHeld(m) => assert_eq!(m, id(7)),
            Reading::Voice(v) => panic!("an unheld past counted: {}", v.as_str()),
        }
    }
}
