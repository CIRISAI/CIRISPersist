//! v63.1.0 -- **DOES THIS KEY STILL SPEAK FOR THE PERSON?** The one question
//! asked before a step that cannot be undone: does key `k`, on row `r`, speak
//! for person `p`, over everything this node holds now? ([`speaks_for`])
//!
//! `seat::statement_voice_at` reads a statement's voice over the row's OWN
//! past. This asks the Kernel's `seat::author_person_at`, which reads the same
//! voice and, beside it, every END of the key held here (a landed removal from
//! the person's list, a revocation): a row speaks for the person where each
//! end reaches it (the row is in the end's past, or the end names it under
//! `refs.trusted_through`, CC 3.3.6.4).
//!
//! THE LINK from a key to its person is read from everything held: a row need
//! not name the list. Where its own past names none, the key speaks for the
//! person whose list has it live now, or had it where every end held reaches
//! the row. A row signed as a person is read over that person's list alone: a
//! key on two persons' lists speaks for the one its statement names.
//!
//! UNDER ITS OWN NAME (`iss` is the key itself) a device on ONE person's list is
//! read as that person's, on the lists of two persons as no one's, and on none
//! as its own. Whose ROW a key signed is [`author_of`]: an end of the key takes
//! no row from its author.
//!
//! Only [`Speaks::Yes`] acts. A row read as [`Speaks::No`] has no effect and is
//! left out of the reading. [`Speaks::NotYet`] waits on the row it names.
//!
//! AN AGENT'S FURTHER KEY (v63.8.0) is read by [`super::agent_keys::speaks`]:
//! no person's list has it, and the agent's owner says whose it is.
//!
//! WHO ASKS: a withdrawal ([`super::withdrawals`]), a key grant, a consent
//! grant, a setting, a contact, an owner binding, a file row, an in-room
//! binding. WHO DOES NOT: a takedown, a quarantine, a release or a verdict
//! (`seat::act_in_force`); the revocation of a consent
//! (`seat::author_revoker_at`: it blocks after the key is gone); a vote on a
//! counted row (judged at the row's own past).
//!
//! THE SET READ: the row, its past, and the key lane of every key in it (lists,
//! removals, revocations), presented by the door every seat reading uses
//! ([`seats::presented_for_signers`]).

use super::seats::{self, AskError, Presented};
use super::withdrawals::{held_proof_of_iss, stand_in};
use crate::ask::rows;
use crate::federation::edition2::names::RowId;
use crate::federation::FederationDirectory;
use crate::present::k5::key_end;
use crate::present::k5::layers::Concluded;
use crate::present::k5::seat::{self, SeatLaw};
use crate::present::seat::{PersistCut, SeatFacts};
use crate::present::{Key, PRow};
use std::collections::BTreeSet;

/// What [`speaks_for`] answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Speaks {
    /// The key speaks for a person on this row.
    Yes {
        /// That person: the one the row is signed as; for a row signed under
        /// the key's own name the person whose list has the key, or the key
        /// itself where no list has it.
        party: Key,
    },
    /// It does not: an end of the key does not reach the row, the key is another
    /// person's, or of two persons and the row names neither, or the row itself
    /// is malformed (one wire row under several crate rows). The row has no
    /// effect.
    No,
    /// It cannot be told yet. An answer is never dropped for that: whoever asks
    /// waits.
    NotYet {
        /// The row that is not held or not decided; the row asked about itself
        /// where no list held has the key.
        waits_on: RowId,
    },
}

/// **Does `key`, on `row`, speak for `person`,** as far as this node knows now?
/// `row` is held, or only offered (then its past is what it names). `standing`
/// are rows in the caller's hand that `row` may name and this node need not
/// hold (a withdrawal's target). An erased row stands in by its id and is not
/// missing.
///
/// v63.10.0 — `at_room` is the room in which the answer is asked, where `person` is a voice of a
/// private room: the one of what the caller compares the party with (the target of a
/// withdrawal, the room that is read), never the one `row` is placed in, which is its signer's
/// choice. A key can begin a list in any room and put on it whom it likes. `None`: the person.
///
/// # Errors
/// A read failure.
pub(crate) async fn speaks_for<D>(
    dir: &D,
    row: &PRow,
    key: &Key,
    person: &Key,
    standing: &[RowId],
    at_room: Option<&str>,
) -> Result<Speaks, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    if key != person && super::agent_keys::is_agent(dir, person).await? {
        return super::agent_keys::speaks(dir, row, key, person).await;
    }
    let held = match held(dir, row, key, person, standing, at_room).await? {
        Ok(h) => h,
        Err(e) if seats::is_split(&e, &row.id) => return Ok(Speaks::No),
        Err(e) => {
            return Ok(Speaks::NotYet {
                waits_on: waits_on(e, row.id)?,
            })
        }
    };
    let yes = |party: &Key| {
        Ok(Speaks::Yes {
            party: party.clone(),
        })
    };
    // A statement names its person: it is read over that person's list, whatever
    // other list has the key. Under the key's own name no list is named.
    let named = (key != person)
        .then(|| seats::read_for_person(&held.set, person))
        .flatten()
        .map(|set| Held {
            set,
            persons: Vec::new(),
        });
    let of_person = named.as_ref().unwrap_or(&held);
    match voice_at(&of_person.set, row, key, true) {
        // The row did not conclude: no answer was given.
        None => return Ok(Speaks::NotYet { waits_on: row.id }),
        Some(None) => return Ok(Speaks::No),
        // No list in the row's own past names the key: read below.
        Some(Some(v)) if v == *key => {}
        Some(Some(v)) if v == *person || key == person => return yes(&v),
        Some(Some(_)) => return Ok(Speaks::No),
    }
    if key == person {
        return match held.now(key) {
            Now::Itself => yes(key),
            // Every end held reaches the row (`voice_at` above): an end takes
            // today's list, not the row, so the person is the one whose list
            // has the key or had it.
            Now::Of(p) => yes(&p),
            Now::NoOne if held.ended(key) => match held.once(key).as_slice() {
                [one] if seats::was_listed(&held.set, key, one) => yes(one),
                _ => Ok(Speaks::No),
            },
            Now::NoOne => Ok(Speaks::No),
        };
    }
    // Every end held reaches the row (`voice_at` above): it stands as the act of
    // the person whose list had the key.
    if of_person.ended(key) {
        return if seats::was_listed(&of_person.set, key, person) {
            yes(person)
        } else {
            Ok(Speaks::No)
        };
    }
    if of_person.live(person, key) {
        return yes(person);
    }
    // In another person's list, the key is that person's; in none held, it is
    // not told yet.
    let others = named_with_its_voice(&held.set, key, person);
    if others.is_empty() {
        return by_record(dir, row, at_room).await;
    }
    let keys = [key.clone(), person.clone()]
        .into_iter()
        .chain(others.iter().cloned())
        .collect();
    let set = match presented(dir, row, keys, standing, at_room).await? {
        Ok(set) => set,
        Err(e) => {
            waits_on(e, row.id)?;
            return by_record(dir, row, at_room).await;
        }
    };
    let held = Held {
        set,
        persons: others,
    };
    match held.now(key) {
        Now::Of(_) => Ok(Speaks::No),
        Now::Itself | Now::NoOne => by_record(dir, row, at_room).await,
    }
}

/// The answer where no list read here links the key to the person: yes where
/// the rows held prove the key one of the person's all the same (a key the
/// person rotated to, [`held_proof_of_iss`]), else not told yet.
async fn by_record<D>(dir: &D, row: &PRow, at_room: Option<&str>) -> Result<Speaks, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    Ok(match held_proof_of_iss(dir, row, false, at_room).await? {
        Some(party) => Speaks::Yes { party },
        None => Speaks::NotYet { waits_on: row.id },
    })
}

/// **Whose row is `row`,** signed by `key` under its own name? The person whose
/// list has the key in the row's own past; else the one person whose list has it
/// now, or had it; else the key itself, as for a key that founded a list of its
/// own and is in no other now. `None` for a key of two persons. An end
/// of the key changes nothing here. `Err` names the row the answer waits on.
///
/// # Errors
/// A read failure.
pub(super) async fn author_of<D>(
    dir: &D,
    row: &PRow,
    key: &Key,
    at_room: Option<&str>,
) -> Result<Result<Option<Key>, RowId>, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let held = match held(dir, row, key, key, &[], at_room).await? {
        Ok(h) => h,
        Err(e) if seats::is_split(&e, &row.id) => return Ok(Ok(None)),
        Err(e) => return waits_on(e, row.id).map(Err),
    };
    if held.persons.is_empty() {
        return Ok(Ok(Some(key.clone())));
    }
    match voice_at(&held.set, row, key, false) {
        None => return Ok(Err(row.id)),
        Some(Some(v)) if v != *key => return Ok(Ok(Some(v))),
        Some(_) => {}
    }
    Ok(Ok(match held.now(key) {
        Now::Of(p) => Some(p),
        Now::NoOne if !held.ended(key) => None,
        Now::Itself if seats::founded_a_list(&held.set, key) => Some(key.clone()),
        // No list has it live: the one that had it.
        Now::Itself | Now::NoOne => match held.once(key).as_slice() {
            [] => Some(key.clone()),
            [one] => Some(one.clone()),
            _ => None,
        },
    }))
}

/// What one answer is read over.
struct Held {
    /// The row, its past and the key lanes.
    set: Presented,
    /// The persons asked about besides the key itself: those whose list rows
    /// name the key, with its own voice on them.
    persons: Vec<Key>,
}

/// Whose the key is now, by the lists held.
enum Now {
    /// No person's list has it.
    Itself,
    /// One person's list has it.
    Of(Key),
    /// The key of two persons, or a key that speaks for no one.
    NoOne,
}

impl Held {
    /// Whether the Kernel's `seat::person_keys` of `person` has `key`.
    fn live(&self, person: &Key, key: &Key) -> bool {
        let law = self.set.law();
        self.set
            .read(|sc, spec| seat::person_keys(sc, law, spec, person).contains(key))
    }

    fn now(&self, key: &Key) -> Now {
        if self.persons.is_empty() || self.live(key, key) {
            return Now::Itself;
        }
        let mut of = self.persons.iter().filter(|p| self.live(p, key));
        match (of.next(), of.next()) {
            (Some(p), None) => Now::Of(p.clone()),
            _ => Now::NoOne,
        }
    }

    /// The persons whose list has or had `key` (the Kernel's
    /// `seat::linked_keys`: the keys of every list it is or was in).
    fn once(&self, key: &Key) -> Vec<Key> {
        let law = self.set.law();
        let linked = self
            .set
            .read(|sc, spec| seat::linked_keys(sc, law, spec, key));
        self.persons
            .iter()
            .filter(|p| linked.contains(*p))
            .cloned()
            .collect()
    }

    /// Whether any end of `key` is held: a landed removal from a list, or a
    /// revocation.
    fn ended(&self, key: &Key) -> bool {
        let law = self.set.law();
        self.set.read(|sc, spec| {
            seat::key_evicted(sc, law, spec, key) || key_end::revoked_at(sc, key, None)
        }) || self
            .set
            .read_keys(|lane| key_end::revoked_at(lane.c, key, None))
    }
}

/// The set [`speaks_for`] and [`author_of`] read. For a row under the key's own
/// name the lanes of the persons whose lists name the key are in it.
async fn held<D>(
    dir: &D,
    row: &PRow,
    key: &Key,
    person: &Key,
    standing: &[RowId],
    at_room: Option<&str>,
) -> Result<Result<Held, AskError>, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut keys = vec![key.clone()];
    if person != key {
        keys.push(person.clone());
    }
    let set = match presented(dir, row, keys.clone(), standing, at_room).await? {
        Ok(set) => set,
        Err(e) => return Ok(Err(e)),
    };
    let persons = if person == key {
        named_with_its_voice(&set, key, person)
    } else {
        Vec::new()
    };
    if persons.is_empty() {
        return Ok(Ok(Held { set, persons }));
    }
    keys.extend(persons.iter().cloned());
    Ok(presented(dir, row, keys, standing, at_room)
        .await?
        .map(|set| Held { set, persons }))
}

/// The persons besides `key` and `person` whose list rows in `set` name `key`
/// and carry its own voice. A list row `key` did not sign adds it to no list.
fn named_with_its_voice(set: &Presented, key: &Key, person: &Key) -> Vec<Key> {
    seats::identities_accepted(set, key)
        .into_iter()
        .filter(|p| p != key && p != person)
        .collect()
}

/// The row, its past and the key lane of `keys`, presented; the erased and the
/// standing rows it lacks left out ([`stand_in`]).
async fn presented<D>(
    dir: &D,
    row: &PRow,
    keys: Vec<Key>,
    standing: &[RowId],
    at_room: Option<&str>,
) -> Result<Result<Presented, AskError>, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut dropped: BTreeSet<RowId> = BTreeSet::new();
    let mut over_names = false;
    let room = at_room.map(str::to_owned);
    loop {
        let over = if over_names {
            row.names
                .iter()
                .copied()
                .filter(|n| !dropped.contains(n))
                .collect()
        } else {
            vec![row.id]
        };
        let read =
            seats::presented_for_signers(dir, over, keys.clone(), dropped.clone(), room.clone());
        let res = read.await;
        // A row of the set (a key's own revocation) may name the record of a
        // device no list has. The record links no key: the set is read without
        // it, so the rows that end the key are.
        if let Some(record) = res.as_ref().err().and_then(seats::unlisted_record) {
            if dropped.insert(record) {
                continue;
            }
        }
        let Err(AskError::Waiting { lacks, .. }) = &res else {
            return Ok(res);
        };
        if !over_names && lacks.contains(&row.id) {
            over_names = true;
            continue;
        }
        if !stand_in(dir, row, lacks, standing, &mut dropped).await? {
            return Ok(res);
        }
        over_names = true;
    }
}

/// The row a reading that gave no answer waits on: the first one lacking, or
/// the one that is not decided or cannot be presented; `asked` where it names
/// none.
///
/// # Errors
/// A failed read is an error, never a wait.
pub(super) fn waits_on(e: AskError, asked: RowId) -> Result<RowId, rows::Error> {
    match e {
        AskError::Waiting { lacks, .. } => Ok(lacks.first().copied().unwrap_or(asked)),
        AskError::UndecidedAt { row, .. } | AskError::Present { row, .. } => Ok(row),
        AskError::Undecided { .. } => Ok(asked),
        e => Err(rows::Error::Directory(Box::new(
            crate::federation::Error::Backend(format!("whose key signed: {e}")),
        ))),
    }
}

/// [`speaks_for`] for several rows, each for the key and the person its
/// presenting statement states, in the order given.
///
/// # Errors
/// As [`speaks_for`].
pub(crate) async fn speak_for_authors<D>(
    dir: &D,
    rows: &[&PRow],
    standing: &[RowId],
    at_room: Option<&str>,
) -> Result<Vec<Speaks>, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(match r.voices.first() {
            Some(v) => Box::pin(speaks_for(dir, r, &v.key, &v.iss, standing, at_room)).await?,
            None => Speaks::No,
        });
    }
    Ok(out)
}

/// Whose voice the Kernel says `key` is on the row, over the set presented: a
/// person's, the key itself where no list in the row's past names it, or
/// `Some(None)`, no one's. With `ends` an end of the key that does not reach the
/// row makes it no one's (`seat::author_person_at`); without, the row's own past
/// alone is read (`seat::author_revoker_at`). `None` where the row did not conclude. The seat law
/// concludes a row of its own families; a row it does not conclude (a file, a
/// grant, a withdrawal of one) is read as a plain row standing at the same
/// place: who signed a row never depends on what the row does.
fn voice_at(p: &Presented, row: &PRow, key: &Key, ends: bool) -> Option<Option<Key>> {
    let with_row;
    let p = if p.rows().iter().any(|r| r.id == row.id) {
        p
    } else {
        with_row = p.with_row(row.clone());
        &with_row
    };
    let law = p.law();
    let ask = |p: &Presented| {
        p.read(|sc, spec| {
            let at = sc.g.idx(&row.id).filter(|&at| sc.concluded(at))?;
            Some(if ends {
                seat::author_person_at(sc, at, law, spec, key)
            } else {
                seat::author_revoker_at(sc, at, law, spec, key)
            })
        })
    };
    ask(p).or_else(|| {
        ask(&p.mapped(|r| {
            if r.id == row.id {
                r.seat = SeatFacts::default();
            }
        }))
    })
}
