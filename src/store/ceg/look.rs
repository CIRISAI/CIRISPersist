//! **A look at every open: does the index have what the rule reads from the statements?** The index is made by [`CegRule`] when a statement
//! comes, and kept. If a later release reads some statement otherwise and nobody noticed (`rule/tests.rs` stands before that), a
//! statement is held and not found, and nobody is told. So some statements are taken out of the log at each open, others each time, the
//! rule reads them, and they are looked for under each of their keys. If one is not there, the index is made again and the host hears of it.
//!
//! - **The sample comes from the files of the log** ([`sample`]), which has no store in its hands: the index does not say what is looked at.
//!   The newest [`NEWEST`], for they stand at the top of the long lists, and [`FROM_ANYWHERE`] places by chance.
//! - It decides only what it can see. A list is read down to [`DEEP`] entries. A statement that is not among them, where the list goes on,
//!   says nothing. So an old message is looked for under its rare keys and not under its family.
//! - A text that the store does not hold is passed over: it was erased, or a cut left it behind the log's end.
//! - An entry too many is not seen. It does no harm, for each read looks at the statement itself.
//!
//! **And once for each build, beside the work, a pass over every statement of the log** ([`beside`]), for only another program can read one
//! otherwise. A note of this device says how far it has come ([`Note`]). When it is done, no open looks at anything. If it finds one that is
//! missing, the host is told, the store goes on serving, and the next open makes the index again: until then answers may lack rows.
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Weak};
use std::time::Duration;

use ceg_store::files::{File, Files};
use ceg_store::log::Change;
use ceg_store::types::{Held, Id, Number, Rule};
use ceg_store::Result;
use serde::{Deserialize, Serialize};

use super::files::{HostFile, HostFiles};
use super::rule::{build, CegRule};
use super::{spaces, CegStore, OpenStore};
use crate::federation::edition2::receipts::statement_id_of;
use crate::host::clock::monotonic_now;

/// So many of the newest.
const NEWEST: usize = 8;
/// So many places of the log by chance. Each costs a third of a millisecond with 1,000,000 statements, and an open is not to wait 5 ms for all of
/// this (measured, `ROWS.md`, section 22).
const FROM_ANYWHERE: usize = 4;
/// So far down a list.
const DEEP: usize = 8;
/// So much is read at a place: a message has some 4 KB, and one that is longer than this is not looked at.
const AT_ONCE: usize = 16 * 1024;

/// What the news calls it ([`super::News::mended`]).
pub(super) const MENDED: &str = "the index, which lacked entries of held statements";

/// What the look found.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Seen {
    /// The statements of the sample that were looked for, without those that are not held any more.
    pub(super) statements: usize,
    /// The places of the index where one was looked for and it could be said whether it is there.
    pub(super) places: usize,
    /// One that lacks an entry, and how many there are.
    pub(super) lacks: Option<(Id, usize)>,
}

/// Which places, from a number that is another at each open.
struct Chance(u64);

impl Chance {
    fn to(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ z >> 30).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ z >> 27).wrapping_mul(0x94D0_49BB_1331_11EB);
        (z ^ z >> 31) % n.max(1)
    }
}

/// How long the item is that begins here, if all of it is here. CBOR of fixed lengths.
fn length_of(b: &[u8]) -> Option<usize> {
    let (mut at, mut left) = (0usize, 1u64);
    while left > 0 {
        left -= 1;
        let first = *b.get(at)?;
        let more = match first & 0x1f {
            0..=23 => 0,
            n @ 24..=27 => 1 << (n - 24),
            _ => return None,
        };
        let mut n = u64::from(first & 0x1f);
        if more > 0 {
            let bytes = b.get(at + 1..at + 1 + more)?;
            n = bytes.iter().fold(0, |n, b| n << 8 | u64::from(*b));
        }
        at += 1 + more;
        // no more items than bytes, so nothing here can grow beyond them
        let inside = match first >> 5 {
            2 | 3 => {
                at = at.checked_add(usize::try_from(n).ok()?)?;
                0
            }
            4 => n,
            // a map: a name and a value for each
            5 => n.checked_add(n)?,
            6 => 1,
            _ => 0,
        };
        left = left.checked_add(inside)?;
        if at > b.len() || left > b.len() as u64 {
            return None;
        }
    }
    Some(at)
}

/// A statement as the log has it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Found {
    number: Number,
    id: Id,
    row: Id,
    text: Vec<u8>,
}

/// The head of a record of the log that has a statement in it, up to the statement: 40 bytes, and the number, the time, the statement's id and
/// the row's (`ceg_store::log`, "A record").
const HEAD: usize = 120;

/// The statement whose text begins here, by the head before it. `None`: this is no record of the log, but a statement that another one has in
/// it, or bytes that look like one.
fn by_its_head(b: &[u8], at: usize) -> Option<(Number, Id, Id)> {
    let head = b.get(at.checked_sub(HEAD)?..at)?;
    let id = |from: usize| Id::try_from(head.get(from..from + 32)?).ok();
    let number = head.get(40..48)?.try_into().ok()?;
    (head[..2] == [0xCE, 1]).then_some((Number::from_le_bytes(number), id(56)?, id(88)?))
}

/// The statements that are whole in these bytes, in their order, read one by one. A statement is in the log byte for byte as it came: tag
/// 18, four parts, and the first is a string of bytes.
fn statements_in(b: &[u8]) -> impl Iterator<Item = Found> + '_ {
    let mut at = 0;
    std::iter::from_fn(move || {
        while at + 3 <= b.len() {
            let begins = b[at] == 0xd2 && b[at + 1] == 0x84 && b[at + 2] >> 5 == 2;
            let head = begins.then(|| by_its_head(b, at)).flatten();
            let found = head.and_then(|(number, id, row)| {
                let text = b[at..at + length_of(&b[at..])?].to_vec();
                (statement_id_of(&text)? == id).then_some(Found {
                    number,
                    id,
                    row,
                    text,
                })
            });
            at += found.as_ref().map_or(1, |f| f.text.len());
            if found.is_some() {
                return found;
            }
        }
        None
    })
}

/// The names of the files of the log of statements, in their order.
fn segments(files: &HostFiles) -> Result<Vec<String>> {
    let mut names = files.names("")?.unwrap_or_default();
    names.retain(|n| {
        // `-b` is one that was written anew without what was erased
        let number = n
            .strip_prefix("log-")
            .map(|n| n.strip_suffix("-b").unwrap_or(n));
        number.is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    });
    names.sort();
    Ok(names)
}

/// A statement from a place of the log by chance. `None`: there is none whole at that place, or the file has gone.
fn from_anywhere(
    files: &HostFiles,
    segments: &[String],
    chance: &mut Chance,
    window: &mut [u8],
) -> Result<Option<Found>> {
    let Some(name) = segments.get(chance.to(segments.len() as u64) as usize) else {
        return Ok(None);
    };
    let Some(file) = files.open(name, false)? else {
        return Ok(None);
    };
    let n = file.read_at(window, chance.to(file.size()?))?;
    Ok(statements_in(&window[..n]).next())
}

/// Some statements out of the log, by its files alone. `chance`: another number gives other ones.
pub(super) fn sample(files: &HostFiles, chance: u64) -> Result<Vec<Found>> {
    let segments = segments(files)?;
    let mut found: Vec<Found> = vec![];
    let mut window = vec![0; AT_ONCE];
    // the newest, from the end backwards. Windows overlap by nothing, so one that lies across two is not seen
    'newest: for name in segments.iter().rev() {
        let Some(file) = files.open(name, false)? else {
            continue;
        };
        let mut end = file.size()?;
        // an end that was written ahead has nothing in it
        for _ in 0..2 * NEWEST {
            let from = end.saturating_sub(AT_ONCE as u64);
            let n = file.read_at(&mut window[..(end - from) as usize], from)?;
            let here: Vec<Found> = statements_in(&window[..n]).collect();
            found.extend(here.into_iter().rev());
            if found.len() >= NEWEST {
                break 'newest;
            }
            end = from;
            if end == 0 {
                break;
            }
        }
    }
    found.truncate(NEWEST);
    let mut chance = Chance(chance);
    // a segment, and a place in it: they are of one size but for the last, so only those that are looked at are opened
    for _ in 0..FROM_ANYWHERE {
        found.extend(from_anywhere(files, &segments, &mut chance, &mut window)?);
    }
    found.sort_unstable();
    found.dedup();
    Ok(found)
}

/// Whether the statement is in this list; `None`: the list goes on below what was read of it.
fn is_in(list: &[Held], statement: &Id) -> Option<bool> {
    let there = list.iter().any(|h| h.statement == *statement);
    (there || list.len() < DEEP).then_some(there)
}

/// Another number at each open.
fn chance_of(files: &HostFiles) -> u64 {
    match files {
        HostFiles::System { .. } => uuid::Uuid::new_v4().as_u64_pair().0,
        // a test that cuts the power has to do the same again
        #[cfg(any(test, feature = "ceg-under-test"))]
        HostFiles::Sim(_) => super::shifted(0),
    }
}

/// Some statements of the log, looked for in the index of this store. `None`: there is nothing to say, or the look came upon an error. An
/// index that breaks here is met by the store as at any other question.
pub(super) fn at_open(files: &HostFiles, store: &CegStore) -> Option<Seen> {
    let seen = sample(files, chance_of(files)).and_then(|sample| look(store, &sample));
    seen.map_err(
        |e| tracing::warn!(error = %e, "ceg: the look at the index did not come to its end"),
    )
    .ok()
}

/// The id before this one.
fn before(id: &Id) -> Id {
    let mut before = *id;
    for byte in before.iter_mut().rev() {
        let (less, borrows) = byte.overflowing_sub(1);
        *byte = less;
        if !borrows {
            break;
        }
    }
    before
}

/// Whether the index has this statement where the rule puts it, for each place where that can be said.
fn places(store: &CegStore, rule: &CegRule, f: &Found) -> Result<Vec<bool>> {
    let reading = rule.read(&f.text);
    let mut places = vec![];
    for key in &reading.keys {
        places.push(is_in(&store.under(key, DEEP)?, &f.id));
    }
    for named in &reading.names {
        places.push(is_in(&store.namers(named, DEEP)?, &f.id));
    }
    for key in &reading.by_row {
        let first = store.rows_under(&[*key], Some(&before(&f.row)), 1)?;
        places.push(Some(first.first() == Some(&f.row)));
    }
    Ok(places.into_iter().flatten().collect())
}

/// Are these statements in the index where the rule puts them?
pub(super) fn look(store: &CegStore, sample: &[Found]) -> Result<Seen> {
    let mut seen = Seen::default();
    let rule = CegRule::default();
    for f in sample {
        let decided = places(store, &rule, f)?;
        // whether it is held at all is asked last, and only where that matters: it costs as much as all of the above
        let lacks = decided.contains(&false);
        if lacks && !store.held(&f.id)?.is_some_and(|h| !h.erased) {
            continue;
        }
        seen.statements += 1;
        seen.places += decided.len();
        if lacks {
            let (_, n) = seen.lacks.get_or_insert((f.id, 0));
            *n += 1;
        }
    }
    Ok(seen)
}

// ---- once for each build

/// Where the note is, in the space of this device's settings.
const LOOKED: &[u8] = b"index looked at";

/// How far the pass beside the work has come.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Pass {
    /// The segment of the log it is in, and the number of the last statement it has looked at.
    segment: u32,
    number: Number,
    /// The number of the newest statement when it began. What came later this build has put itself.
    end: Number,
    /// The statements that could not be decided, for they stand far down a long list.
    undecided: Undecided,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum State {
    /// This build has the store open or had, and has looked at it so far.
    UnderWay(Pass),
    /// It has looked at every statement, and nothing is missing.
    Well,
    /// **It has not looked**: it has made the index again from the whole log.
    MadeAgain,
    /// It has looked at every statement and nothing was missing, but for so many that it could not decide.
    Partly(Undecided),
    /// Something is missing: the next open is to make the index again.
    Lacks,
}

/// **Which build has looked, and what came of it.** Only another program can read a statement otherwise, so one pass for each is enough. It is
/// kept in this device's facts, and lost with them: then the pass begins anew.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Note {
    build: u64,
    state: State,
}

/// What an open has to do.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Due {
    /// This build has looked at all of it already, or there is nothing to look at.
    Nothing,
    /// A look now, and the pass beside the work.
    Look,
    /// Something was missing the last time.
    MakeAgain,
}

fn note(store: &CegStore) -> Option<Note> {
    let kept = store.fact(spaces::DEVICE, LOOKED).ok().flatten()?;
    super::fold::decode(&kept).ok()
}

/// **How far a build of this program has looked at the index**, and what came of it. The note of it stays in the store, and only the build that made
/// it goes by it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexLook {
    /// The build that has the store open: a number of the version of this crate, of the rule of the index and of what it takes from CIRISVerify.
    pub build: u64,
    /// What it has found.
    pub found: IndexLooked,
}

/// How many statements could not be decided under some key, **and under which kind of key**. Each was looked for under all the others that it has,
/// and is there. One that is undecided under two kinds counts under both, and once in `statements`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Undecided {
    /// The statements.
    pub statements: u64,
    /// Under all rows of their family. All chats of a store are one family.
    pub family: u64,
    /// Under what their key has signed.
    pub signer: u64,
    /// Under the rows of a family by or about one person.
    pub person_in_family: u64,
    /// Under the rows that name one row: a room's founding row, or the target of an act.
    pub named_row: u64,
    /// Under all rows that name a row as their target.
    pub with_a_target: u64,
    /// Under any other key.
    pub other: u64,
}

impl Undecided {
    /// One more statement that is undecided under these kinds.
    fn count(&mut self, under: &BTreeSet<Under>) {
        self.statements += 1;
        for kind in under {
            *match kind {
                Under::Family => &mut self.family,
                Under::Signer => &mut self.signer,
                Under::PersonInFamily => &mut self.person_in_family,
                Under::NamedRow => &mut self.named_row,
                Under::WithATarget => &mut self.with_a_target,
                Under::Other => &mut self.other,
            } += 1;
        }
    }
}

/// A kind of key, for [`Undecided`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Under {
    Family,
    Signer,
    PersonInFamily,
    NamedRow,
    WithATarget,
    Other,
}

impl Under {
    /// By the number that the key begins with (`rule.rs`, `Keys`).
    fn of(key: &[u8]) -> Self {
        match key.first() {
            Some(2) => Self::Family,
            Some(3) => Self::Signer,
            Some(6) => Self::NamedRow,
            Some(7) => Self::WithATarget,
            Some(16..=18) => Self::PersonInFamily,
            _ => Self::Other,
        }
    }
}

/// What came of the look at the index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexLooked {
    /// The look is under way beside the work: up to the statement with this number, of the last that it looks at. So many of them could not be
    /// decided.
    UnderWay {
        /// The number of the last statement that was looked at.
        up_to: u64,
        /// The number at which the look ends.
        of: u64,
        /// Those that could not be decided so far.
        undecided: Undecided,
    },
    /// Every statement was looked at and is where it belongs.
    Well,
    /// Every statement was looked at and nothing was missing, **but for some nobody could decide under each of their keys** ([`Undecided`]): they
    /// stand too far down a long list. If one of them is missing there, a read by that key may lack it, and nobody is told. This build does not look
    /// again.
    Undecided(Undecided),
    /// Nobody has looked: this build made the index again from the whole log. What it could not read of the log is told as damage.
    MadeAgain,
    /// **Entries are missing, and answers may lack rows.** Open the store again, and the index is made again.
    Lacks,
}

/// Keep in memory what the note says, for the news.
fn tell(store: &CegStore, state: State) {
    let found = match state {
        State::UnderWay(p) => IndexLooked::UnderWay {
            up_to: p.number,
            of: p.end,
            undecided: p.undecided,
        },
        State::Well => IndexLooked::Well,
        State::Partly(n) => IndexLooked::Undecided(n),
        State::MadeAgain => IndexLooked::MadeAgain,
        State::Lacks => IndexLooked::Lacks,
    };
    *store.looked() = Some(IndexLook {
        build: build(),
        found,
    });
}

/// The note as a text.
#[cfg(feature = "ceg-under-test")]
pub(super) fn said(store: &CegStore) -> String {
    format!("{:?}", note(store).map(|n| n.state))
}

/// The note says that something is missing, so the next open makes the index again.
#[cfg(feature = "ceg-under-test")]
pub(super) fn lacks(store: &CegStore) {
    write(store, State::Lacks, true);
}

/// Written now or with the next change of facts. A disk that takes nothing stops no open: it is looked again then.
fn write(store: &CegStore, state: State, now: bool) {
    let build = build();
    let written = super::fold::encode(&Note { build, state }).and_then(|value| {
        let change = [Change {
            space: spaces::DEVICE,
            key: LOOKED,
            value: Some(&value),
        }];
        match now {
            true => store.change(&change),
            false => store.later(&change),
        }
    });
    tell(store, state);
    if let Err(e) = written {
        tracing::warn!(error = %e, ?state, "ceg: what the look at the index found was not written down");
    }
}

/// What this open has to do. It writes down that this build has the store before anybody can put a statement.
pub(super) fn due(store: &CegStore) -> Due {
    let Ok(Some(newest)) = store.newest() else {
        return Due::Nothing;
    };
    let known = note(store);
    let mine = known.filter(|n| n.build == build()).map(|n| n.state);
    if let Some(state @ (State::Well | State::Partly(_) | State::MadeAgain)) = mine {
        tell(store, state);
        return Due::Nothing;
    }
    // also before the index is made again: a cut in the middle of that is then gone on with, and not begun anew
    if let Some(state @ State::UnderWay(_)) = mine {
        tell(store, state);
    } else {
        let end = newest.number;
        let pass = Pass {
            end,
            ..Pass::default()
        };
        write(store, State::UnderWay(pass), true);
    }
    match known.map(|n| n.state) {
        Some(State::Lacks) => Due::MakeAgain,
        _ => Due::Look,
    }
}

/// This build has made the index from the whole log. A pass would ask it for what it has just put, so none begins, and the note says so and not
/// that anybody has looked. What could not be read of the log the open tells of itself, as damage.
pub(super) fn made_again(store: &CegStore) {
    write(store, State::MadeAgain, false);
}

// ---- the pass beside the work

/// Before it begins, so that the host's own start goes first.
const FIRST: Duration = Duration::from_secs(if cfg!(test) { 0 } else { 2 });
/// After so much work it leaves the processor to others, three times as long.
const AT_WORK: Duration = Duration::from_millis(1);
/// So many statements are looked at before the note says so. It waits for a change of facts and costs no sync.
const NOTED: usize = 500;
/// A list up to this long is read again for each statement; a longer one is kept in memory for the pass.
const SHORT: usize = if cfg!(test) { 8 } else { 32 };
/// So far down a list is read, once in a pass. Whoever puts a statement waits meanwhile, some 20 ms with 17,000 statements and 50 with
/// 1,000,000 (measured, `ROWS.md`, section 22). What stands below that cannot be decided.
const LONG: usize = if cfg!(test) { 250 } else { 20_000 };
/// So many numbers of long lists are kept in memory at the most, 32 MB. A statement stands in some six lists, so a store of 1,000,000 needs less.
const KEPT: usize = 8 << 20;
/// After a list was read the pass rests so many times as long as that took, for whoever puts a statement has waited for it.
const REST_AFTER_A_LIST: u32 = 10;

/// The name in [`super::News::unfinished`]. Until the store is opened again it goes on serving, and answers may lack rows.
pub(super) const LACKS: &str = "THE INDEX LACKS ENTRIES of held statements, so answers may lack rows: open the store again, and it is made again";

/// The long lists of the index that the pass has read, **each of them once**: where there is no room for one more, it is not decided whether a
/// statement is in it. To forget one and read it again would cost more than all the rest: with 1,000,000 statements in 333 chats, mixed, a pass that did
/// so came to 10,000 statements in 7 minutes. Each was read after the pass had begun, so it has every statement that is looked at.
struct Lists {
    kept: HashMap<Vec<u8>, List>,
    /// How many numbers there are in all of them, and how many there may be.
    numbers: usize,
    room: usize,
    /// Where the pass was when room was made the last time.
    made_room: Number,
    /// How long the lists took that were read since somebody asked.
    took: Duration,
}

/// A list down to a depth.
struct List {
    /// The numbers in it, the highest first. There is no statement with a higher one than 32 bits have.
    numbers: Vec<u32>,
    /// It has every number of the list from this one on.
    down_to: Number,
}

impl Default for Lists {
    fn default() -> Self {
        Self {
            kept: HashMap::default(),
            numbers: 0,
            room: KEPT,
            made_room: 0,
            took: Duration::ZERO,
        }
    }
}

impl Lists {
    /// Whether this number is in the list that `read` gives, down to a depth. `None`: it may be further down. The numbers that are asked for
    /// only rise.
    fn has(
        &mut self,
        list: &[u8],
        number: Number,
        read: impl Fn(usize) -> Result<Vec<Held>>,
    ) -> Result<Option<bool>> {
        if !self.kept.contains_key(list) {
            let top = read(SHORT)?;
            if top.iter().any(|h| h.number == number) {
                return Ok(Some(true));
            }
            if top.len() < SHORT {
                return Ok(Some(false));
            }
            if !self.has_room(number) {
                return Ok(None);
            }
            let begun = monotonic_now();
            let held = read(LONG)?;
            self.took += begun.elapsed();
            let whole = held.len() < LONG;
            let numbers: Vec<u32> = (held.iter())
                .map(|h| u32::try_from(h.number).unwrap_or(u32::MAX))
                .collect();
            let down_to = held.last().filter(|_| !whole).map_or(0, |h| h.number);
            self.numbers += numbers.len();
            self.kept.insert(list.to_vec(), List { numbers, down_to });
        }
        let List { numbers, down_to } = &self.kept[list];
        let there = numbers
            .binary_search_by(|n| number.cmp(&Number::from(*n)))
            .is_ok();
        Ok((there || number >= *down_to).then_some(there))
    }

    /// Whether one more list can be kept. If not, the numbers below this one go first, for nobody asks for them any more. That goes over all the
    /// lists, so it is not done again before the pass has come a good way further.
    fn has_room(&mut self, number: Number) -> bool {
        if self.numbers + LONG > self.room && number >= self.made_room + LONG as u64 {
            self.made_room = number;
            for list in self.kept.values_mut() {
                let still = (list.numbers).partition_point(|n| Number::from(*n) >= number);
                list.numbers.truncate(still);
                list.numbers.shrink_to_fit();
            }
            self.numbers = self.kept.values().map(|l| l.numbers.len()).sum();
        }
        self.numbers + LONG <= self.room
    }
}

/// What came of one statement.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Came {
    /// It is where the rule puts it, or it is not held any more.
    Well,
    /// Where it could be said it is there, and under these kinds of keys it could not.
    Undecided(BTreeSet<Under>),
    /// It is not where the rule puts it, or not in the index at all.
    Lacks,
}

fn one(store: &CegStore, rule: &CegRule, lists: &mut Lists, f: &Found) -> Result<Came> {
    let reading = rule.read(&f.text);
    let (mut undecided, mut lacks) = (BTreeSet::new(), false);
    let mut seen = |under: Under, there: Option<bool>| match there {
        Some(there) => lacks |= !there,
        None => _ = undecided.insert(under),
    };
    for key in &reading.keys {
        let there = lists.has(key, f.number, |n| store.under(key, n))?;
        seen(Under::of(key), there);
    }
    for named in &reading.names {
        let there = lists.has(named, f.number, |n| store.namers(named, n))?;
        seen(Under::NamedRow, there);
    }
    for key in &reading.by_row {
        let first = store.rows_under(&[*key], Some(&before(&f.row)), 1)?;
        seen(Under::Other, Some(first.first() == Some(&f.row)));
    }
    // a statement without a name or a key is asked for by its id
    let nowhere = reading.keys.is_empty() && reading.names.is_empty() && reading.by_row.is_empty();
    if lacks || nowhere {
        // the pass stops before what a cut left behind the log's end, so one that nobody knows is missing too
        let held = store.held(&f.id)?;
        if held.is_none() || lacks && held.is_some_and(|h| !h.erased) {
            return Ok(Came::Lacks);
        }
        return Ok(Came::Well);
    }
    Ok(match undecided.is_empty() {
        true => Came::Well,
        false => Came::Undecided(undecided),
    })
}

/// The statements of the log in their order, by its files alone, record by record.
struct Walk<'a> {
    files: &'a HostFiles,
    /// The segments that are still to be read, the last one first. The end of this is where it is now.
    segments: Vec<u32>,
    file: Option<HostFile>,
    /// The place of the next record.
    at: u64,
}

/// Behind the header of a segment.
const FIRST_RECORD: u64 = 1024;

impl<'a> Walk<'a> {
    /// From the beginning of this segment.
    fn from(files: &'a HostFiles, segment: u32) -> Result<Self> {
        let names = segments(files)?;
        let numbers = names.iter().filter_map(|n| {
            let n = n.strip_prefix("log-")?;
            n.strip_suffix("-b").unwrap_or(n).parse().ok()
        });
        let mut segments: Vec<u32> = numbers.filter(|n| *n >= segment).collect();
        segments.sort_unstable_by(|a, b| b.cmp(a));
        segments.dedup();
        Ok(Self {
            files,
            segments,
            file: None,
            at: FIRST_RECORD,
        })
    }

    /// The file of a segment. While it is written anew there are two, and one that is not whole has no header yet.
    fn open(&self, segment: u32) -> Result<Option<HostFile>> {
        for name in ["", "-b"].map(|b| format!("log-{segment:08}{b}")) {
            if let Some(file) = self.files.open(&name, false)? {
                let mut magic = [0; 8];
                if file.read_at(&mut magic, 0)? == 8 && magic.starts_with(b"cegstor") {
                    return Ok(Some(file));
                }
            }
        }
        Ok(None)
    }

    /// The next statement with a number above this one that is there whole. The ones before it are passed over without reading them. `None`:
    /// the log ends.
    fn next(&mut self, after: Number) -> Result<Option<Found>> {
        loop {
            let Some(segment) = self.segments.last() else {
                return Ok(None);
            };
            if self.file.is_none() {
                self.file = self.open(*segment)?;
                self.at = FIRST_RECORD;
            }
            let Some(file) = &self.file else {
                self.segments.pop();
                continue;
            };
            let size = file.size()?;
            let mut head = [0; HEAD];
            if file.read_at(&mut head, self.at)? < HEAD {
                // where it is shorter than this place it was written anew under the other name and cut to nothing: then from its beginning, for
                // what was looked at is known by its number
                if file.size()? >= self.at {
                    self.segments.pop();
                }
                self.file = None;
                continue;
            }
            let field = |at: usize| {
                u32::from_le_bytes([head[at], head[at + 1], head[at + 2], head[at + 3]])
            };
            let (len, body) = (u64::from(field(4)), u64::from(field(12)));
            let here = self.at;
            let sane = head[0] == 0xCE && len >= 40 && len % 8 == 0 && here + len <= size;
            // where nothing can be read a record begins at one of the next places
            self.at += if sane { len } else { 8 };
            if !sane || HEAD as u64 + body > len {
                continue;
            }
            let Some((number, id, row)) = by_its_head(&head, HEAD).filter(|f| f.0 > after) else {
                continue;
            };
            let mut text = vec![0; body as usize];
            let read = file.read_at(&mut text, here + HEAD as u64)?;
            // one that is erased, or damaged, is not what its head says
            if read == text.len() && statement_id_of(&text) == Some(id) {
                let found = Found {
                    number,
                    id,
                    row,
                    text,
                };
                return Ok(Some(found));
            }
        }
    }
}

/// Go over the log in a thread of its own, from where the note says. No lock is held between two statements, and between them the store can
/// go: then it ends, and the next open goes on.
pub(super) fn beside(open: &Arc<OpenStore>, files: HostFiles) {
    let open = Arc::downgrade(open);
    let thread = std::thread::Builder::new().name("ceg-look".to_owned());
    if let Err(e) = thread.spawn(move || run(&open, &files)) {
        tracing::warn!(error = %e, "ceg: no thread for the look at the index; the next open looks again");
    }
}

fn run(open: &Weak<OpenStore>, files: &HostFiles) {
    std::thread::sleep(FIRST);
    if let Err(e) = pass(open, files) {
        // whoever asks the index next hears it too
        tracing::warn!(error = %e, "ceg: the look at the index did not come to its end; the next open goes on with it");
    }
}

fn pass(open: &Weak<OpenStore>, files: &HostFiles) -> Result<()> {
    let known = open.upgrade().and_then(|open| note(&open.store));
    let mine = known.filter(|n| n.build == build());
    let Some(State::UnderWay(mut pass)) = mine.map(|n| n.state) else {
        return Ok(());
    };
    let (rule, mut lists) = (CegRule::default(), Lists::default());
    let mut walk = Walk::from(files, pass.segment)?;
    let (mut since, mut begun) = (0, monotonic_now());
    loop {
        if begun.elapsed() >= AT_WORK {
            if !cfg!(test) {
                let took = std::mem::take(&mut lists.took);
                let rest = 3 * begun.elapsed().min(10 * AT_WORK) + REST_AFTER_A_LIST * took;
                std::thread::sleep(rest);
            }
            begun = monotonic_now();
        }
        let next = walk.next(pass.number)?.filter(|f| f.number <= pass.end);
        let Some(open) = open.upgrade() else {
            return Ok(());
        };
        let store = &open.store;
        let Some(found) = next else {
            let state = match pass.undecided {
                Undecided { statements: 0, .. } => State::Well,
                some => State::Partly(some),
            };
            write(store, state, false);
            return Ok(());
        };
        match one(store, &rule, &mut lists, &found)? {
            Came::Well => {}
            Came::Undecided(under) => pass.undecided.count(&under),
            Came::Lacks => {
                let statement = hex::encode(found.id);
                tracing::error!(statement, "ceg: {LACKS}");
                write(store, State::Lacks, true);
                let first = Some(format!("the statement {statement}"));
                store.absence().unfinished(LACKS, 1, first);
                return Ok(());
            }
        }
        pass.number = found.number;
        pass.segment = walk.segments.last().copied().unwrap_or(pass.segment);
        since += 1;
        if since == NOTED {
            since = 0;
            write(store, State::UnderWay(pass), false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ask::rows::decode_statement;
    use crate::federation::edition2::names::RowId;
    use crate::store::ceg::rule::tests::blind_for;
    use crate::store::ceg::rule::Keys;
    use crate::store::ceg::{CegBackend, Failed};
    use ceg_store::files::Durability;
    use ciris_verify_core::cde::Value;
    use ciris_verify_core::edition2::{row_ref, sign_row_statement};
    use std::path::Path;
    use std::time::Instant;

    /// Row `n` of these; its signer's mark is in each.
    fn row(mark: &[u8; 32], n: u64) -> Vec<u8> {
        let key = ciris_crypto::composite::CompositeSigningKey::from_seeds(&[1; 32], &[2; 32]);
        let me = "urn:ietf:params:oauth:ckt:sha-256:me";
        let t = |s: &str| Value::Text(s.to_owned());
        let refs =
            [("prev", 7), ("target", n as u8)].map(|(role, id)| (t(role), row_ref(&[id; 32])));
        let payload = vec![
            (t("asserted_at"), Value::Uint(n)),
            (t("author"), t(&format!("{me}{}", n % 3))),
            (t("mark"), Value::Bytes(mark.to_vec())),
            (t("refs"), Value::Map(refs.into())),
        ];
        sign_row_statement(
            &key,
            me,
            me,
            "scores",
            "chat:.",
            &Value::Map(payload),
            vec![],
        )
        .unwrap()
    }

    async fn open(folder: &Path) -> CegBackend {
        CegBackend::open(folder).await.unwrap()
    }

    async fn put(ceg: &CegBackend, mark: &[u8; 32], rows: std::ops::Range<u64>) {
        for n in rows {
            let one = decode_statement(&row(mark, n)).unwrap();
            assert!(ceg.put_edition2_statement(&one).await.unwrap());
        }
    }

    fn files(folder: &Path) -> HostFiles {
        HostFiles::new(folder, Durability::Synced).unwrap()
    }

    /// A statement as it is found, under this number.
    fn found(text: Vec<u8>, number: u64) -> Found {
        Found {
            number,
            id: statement_id_of(&text).unwrap(),
            row: RowId::of_statement(&text).unwrap().0,
            text,
        }
    }

    /// The record of the log that has it, by the log's own description.
    fn record(f: &Found) -> Vec<u8> {
        let mut head = [0; HEAD];
        (head[0], head[1]) = (0xCE, 1);
        head[40..48].copy_from_slice(&f.number.to_le_bytes());
        head[56..88].copy_from_slice(&f.id);
        head[88..].copy_from_slice(&f.row);
        [&head[..], &f.text].concat()
    }

    const SOME: Undecided = Undecided {
        statements: 5,
        family: 4,
        signer: 0,
        person_in_family: 3,
        named_row: 2,
        with_a_target: 0,
        other: 1,
    };

    use crate::store::ceg::shifted as seed;

    fn unfinished(ceg: &CegBackend) -> Vec<&'static str> {
        ceg.news().unfinished.iter().map(|u| u.work).collect()
    }

    fn state(ceg: &CegBackend) -> Option<State> {
        // what waits is not in the store yet
        ceg.open.store.flush().unwrap();
        let note = note(&ceg.open.store)?;
        assert_eq!(note.build, build());
        Some(note.state)
    }

    /// What the host is told of the look, by this build.
    fn told(ceg: &CegBackend) -> IndexLooked {
        let look = ceg.news().index_look.expect("it is told");
        assert_eq!(look.build, build());
        look.found
    }

    /// Wait for the look beside the work to end.
    async fn ended(ceg: &CegBackend) -> State {
        for _ in 0..600 {
            if let Some(state) = state(ceg).filter(|s| !matches!(s, State::UnderWay(_))) {
                return state;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("it did not end");
    }

    fn noted(ceg: &CegBackend, build: u64, state: State) {
        let value = super::super::fold::encode(&Note { build, state }).unwrap();
        let (space, key, value) = (spaces::DEVICE, LOOKED, Some(&value[..]));
        let store = &ceg.open.store;
        store.change(&[Change { space, key, value }]).unwrap();
    }

    /// The pass from here on, to the end that the store has now.
    fn pass_from(ceg: &CegBackend, number: Number) -> State {
        let end = ceg.open.store.newest().unwrap().unwrap().number;
        let pass = Pass {
            number,
            end,
            ..Pass::default()
        };
        noted(ceg, build(), State::UnderWay(pass));
        run(&Arc::downgrade(&ceg.open), &files(&ceg.open.path));
        state(ceg).unwrap()
    }

    /// One old row in a hundred lacks a key, which the look at the open sees by a chance only. The pass sees it. The host is told, the store goes on
    /// serving, the next open makes the index again, and the one after that has nothing to do.
    #[tokio::test]
    async fn the_pass_finds_the_one_that_is_missing() {
        let (folder, mark, mut rare) = (tempfile::tempdir().unwrap(), [0xB4; 32], [0xB5; 32]);
        // no id that these rows name has these bytes
        rare[31] = 0;
        let ceg = open(folder.path()).await;
        blind_for(rare, Some(6));
        for n in 0..200 {
            let mark = if n == 100 { rare } else { mark };
            put(&ceg, &mark, n..n + 1).await;
        }
        blind_for(rare, None);
        assert_eq!(state(&ceg), None, "a new store has nothing to look at");
        // the numbers begin with 1. Behind that one all is well, and it is looked at only if the pass has not been there
        assert_eq!(pass_from(&ceg, 101), State::Well);
        assert_eq!(pass_from(&ceg, 100), State::Lacks);
        assert_eq!(unfinished(&ceg), [LACKS]);
        assert_eq!(told(&ceg), IndexLooked::Lacks);
        assert!(!ceg.news().is_well());
        let one = decode_statement(&row(&mark, 5)).unwrap();
        assert_eq!(ceg.edition2_voices(&one.row_id).await.unwrap().len(), 1);
        drop(ceg);
        let ceg = open(folder.path()).await;
        assert_eq!(mended(&ceg), ["the index", MENDED]);
        assert_eq!(unfinished(&ceg), Vec::<&str>::new());
        let under = ceg.open.store.under(&Keys::target(&[100; 32]), 9).unwrap();
        assert_eq!(under.len(), 1);
        // nobody has looked since, and nobody says so
        assert_eq!(state(&ceg), Some(State::MadeAgain));
        assert_eq!(told(&ceg), IndexLooked::MadeAgain);
        assert_eq!(pass_from(&ceg, 0), State::Well);
        assert_eq!(told(&ceg), IndexLooked::Well);
        drop(ceg);
        assert_eq!(mended(&open(folder.path()).await), Vec::<&str>::new());
    }

    /// Each build looks at everything once. Its own open begins the pass, and when that is done no open looks at anything.
    #[tokio::test]
    async fn each_build_looks_once() {
        let (folder, mark) = (tempfile::tempdir().unwrap(), [0xB6; 32]);
        let ceg = open(folder.path()).await;
        assert_eq!(due(&ceg.open.store), Due::Nothing);
        put(&ceg, &mark, 0..30).await;
        drop(ceg);
        let ceg = open(folder.path()).await;
        assert_eq!(ended(&ceg).await, State::Well);
        let store = &ceg.open.store;
        let begun = |end| {
            State::UnderWay(Pass {
                end,
                ..Pass::default()
            })
        };
        // another build had it, whatever it found: this one has not looked, and says so before anybody puts a statement
        for (other, expected) in [
            (State::Well, Due::Look),
            (State::Partly(SOME), Due::Look),
            (State::MadeAgain, Due::Look),
            (begun(7), Due::Look),
            (State::Lacks, Due::MakeAgain),
        ] {
            noted(&ceg, build() ^ 1, other);
            assert_eq!(due(store), expected);
            assert_eq!(state(&ceg), Some(begun(30)));
        }
        // its own: what is under way goes on from there
        for (mine, expected, then) in [
            (State::Well, Due::Nothing, State::Well),
            (State::Partly(SOME), Due::Nothing, State::Partly(SOME)),
            (State::MadeAgain, Due::Nothing, State::MadeAgain),
            (begun(7), Due::Look, begun(7)),
            (State::Lacks, Due::MakeAgain, begun(30)),
        ] {
            noted(&ceg, build(), mine);
            assert_eq!(due(store), expected);
            assert_eq!(state(&ceg), Some(then));
        }
        // a note that nobody can read is none
        let (space, key, value) = (spaces::DEVICE, LOOKED, Some(&b"?"[..]));
        store.change(&[Change { space, key, value }]).unwrap();
        assert_eq!(due(store), Due::Look);
    }

    /// The oldest stand so far down a list that nobody can say whether they are there. Then it is not said that all is well.
    #[tokio::test]
    async fn what_cannot_be_decided_is_counted() {
        let (folder, mark) = (tempfile::tempdir().unwrap(), [0xBA; 32]);
        let ceg = open(folder.path()).await;
        put(&ceg, &mark, 0..300).await;
        // all 300 have one signer, one family, one subject, one `prev`, and a target
        let n = 300 - LONG as u64;
        let of_300 = Undecided {
            statements: n,
            family: n,
            signer: n,
            person_in_family: n,
            named_row: n,
            with_a_target: n,
            other: 0,
        };
        assert_eq!(pass_from(&ceg, 0), State::Partly(of_300));
        assert_eq!(told(&ceg), IndexLooked::Undecided(of_300));
        // what was counted before the pass was cut short is not forgotten
        let pass = Pass {
            number: 299,
            end: 300,
            undecided: SOME,
            segment: 1,
        };
        noted(&ceg, build(), State::UnderWay(pass));
        run(&Arc::downgrade(&ceg.open), &files(folder.path()));
        assert_eq!(state(&ceg), Some(State::Partly(SOME)));
        assert!(ceg.news().unfinished.is_empty());
        // the host reads the number, now and after an open that has nothing to do
        assert_eq!(told(&ceg), IndexLooked::Undecided(SOME));
        drop(ceg);
        let ceg = open(folder.path()).await;
        assert_eq!(told(&ceg), IndexLooked::Undecided(SOME));
        assert_eq!(state(&ceg), Some(State::Partly(SOME)));
    }

    /// Each long list is read once, however many there are. Where there is no room for one more it is not decided, and room comes when the pass has
    /// gone by what is kept.
    #[tokio::test]
    async fn no_list_is_read_twice() {
        let (folder, mark) = (tempfile::tempdir().unwrap(), [0xBD; 32]);
        let ceg = open(folder.path()).await;
        put(&ceg, &mark, 0..900).await;
        let all = ceg.open.store.feed(0, usize::MAX).unwrap();
        assert_eq!(all.len(), 900);
        // three lists that take turns, and each has every third statement
        let reads = std::cell::RefCell::new([0; 3]);
        let mut lists = Lists {
            room: 2 * LONG + 100,
            ..Lists::default()
        };
        let mut said = [[0; 3]; 3];
        for held in &all {
            let list = held.number as usize % 3;
            let read = |n: usize| {
                reads.borrow_mut()[list] += usize::from(n == LONG);
                let its = all.iter().rev().filter(|h| h.number as usize % 3 == list);
                Ok(its.take(n).copied().collect())
            };
            let has = lists.has(&[list as u8], held.number, read).unwrap();
            said[list][match has {
                Some(true) => 0,
                Some(false) => 1,
                None => 2,
            }] += 1;
            assert!(lists.numbers <= lists.room);
        }
        assert_eq!(*reads.borrow(), [1; 3]);
        // the first two are read at once, but for the 50 below the depth. For the third there is room behind the 500th
        let of_the_third = said.iter().find(|s| s[2] != 50).expect("one had to wait");
        assert_eq!(
            said.iter().filter(|s| **s == [250, 0, 50]).count(),
            2,
            "{said:?}"
        );
        assert!(of_the_third[0] >= 100 && of_the_third[2] >= 100, "{said:?}");
        assert_eq!(of_the_third[1], 0);
    }

    /// Each kind of key counts for itself, and a statement once.
    #[test]
    fn the_undecided_are_counted_by_the_kind_of_key() {
        let kinds = [
            Keys::family("f"),
            Keys::signer(&[1; 32]),
            Keys::target(&[1; 32]),
            Keys::targets(),
            Keys::about("f", "p")[0],
            Keys::by("f", "p")[1],
            Keys::roster(&[1; 32]),
        ]
        .map(|key| Under::of(&key));
        let mut n = Undecided::default();
        for some in [
            &kinds[..],
            &kinds[..1],
            &kinds[..2],
            &kinds[2..4],
            &kinds[..1],
        ] {
            n.count(&some.iter().copied().collect());
        }
        let expected = Undecided {
            statements: 5,
            family: 4,
            signer: 2,
            person_in_family: 1,
            named_row: 2,
            with_a_target: 2,
            other: 1,
        };
        assert_eq!(n, expected);
    }

    /// The log has a statement that the index does not know at all: here one stands where another was. Behind the newest one a cut can leave such a
    /// text, and that is no fault.
    #[tokio::test]
    async fn a_statement_that_the_index_does_not_hold_is_found() {
        for (number, expected) in [(11, State::Lacks), (99, State::Well)] {
            let (folder, mark) = (tempfile::tempdir().unwrap(), [0xB7; 32]);
            let ceg = open(folder.path()).await;
            put(&ceg, &mark, 0..20).await;
            let which = if number == 11 { 10 } else { 19 };
            let old = decode_statement(&row(&mark, which)).unwrap();
            let at = ceg.open.store.held(&old.statement_id).unwrap().unwrap().at;
            let log = folder.path().join("log-00000001");
            let mut bytes = std::fs::read(&log).unwrap();
            // of the same length, so the head keeps its lengths
            let other = record(&found(row(&[0xB8; 32], which), number));
            let at = at.offset as usize;
            for (from, to) in [(0, 4), (40, other.len())] {
                bytes[at + from..at + to].copy_from_slice(&other[from..to]);
            }
            std::fs::write(&log, bytes).unwrap();
            assert_eq!(pass_from(&ceg, 0), expected, "number {number}");
        }
    }

    /// A record is damaged where the text is whole, and the index is made again without it. That happens once and not at every open, the note does not
    /// say that anybody has looked, **and the host is told of the loss at each of these opens.**
    #[tokio::test]
    async fn a_damaged_record_is_told_at_every_open_and_the_index_is_made_again_once() {
        let (folder, mark) = (tempfile::tempdir().unwrap(), [0xBC; 32]);
        let ceg = open(folder.path()).await;
        put(&ceg, &mark, 0..20).await;
        let hurt = decode_statement(&row(&mark, 10)).unwrap();
        let at = ceg.open.store.held(&hurt.statement_id).unwrap().unwrap().at;
        drop(ceg);
        let log = folder.path().join("log-00000001");
        let mut bytes = std::fs::read(&log).unwrap();
        // in the time at which it was first held
        bytes[at.offset as usize + 50] ^= 1;
        std::fs::write(&log, bytes).unwrap();
        std::fs::remove_file(folder.path().join("index")).unwrap();
        for n in 0..3 {
            let ceg = open(folder.path()).await;
            let news = ceg.news();
            assert_eq!(mended(&ceg).len(), usize::from(n == 0), "open {n}");
            assert!(!news.is_well(), "open {n}");
            assert_eq!(news.damage_at_open.len(), usize::from(n == 0), "open {n}");
            // an open that does not read that part of the log again knows it all the same
            assert!(news.statements_lost, "open {n}");
            assert_eq!(news.losses.statements, 1, "open {n}");
            assert_eq!(told(&ceg), IndexLooked::MadeAgain);
            assert_eq!(state(&ceg), Some(State::MadeAgain));
        }
        // and a pass, if one began, would not find it missing: the store has made the record a blank one
        assert_eq!(pass_from(&open(folder.path()).await, 0), State::Well);
    }

    /// The store is closed under the pass: nobody waits for it, and the next open goes on.
    #[tokio::test]
    async fn it_ends_when_the_store_is_closed() {
        let (folder, mark) = (tempfile::tempdir().unwrap(), [0xB9; 32]);
        let ceg = open(folder.path()).await;
        put(&ceg, &mark, 0..5).await;
        let open_store = Arc::downgrade(&ceg.open);
        drop(ceg);
        assert!(open_store.upgrade().is_none(), "it is still open");
        let begun = Instant::now();
        run(&open_store, &files(folder.path()));
        assert!(begun.elapsed() < Duration::from_millis(100));
        for _ in 0..30 {
            // opened, and closed under a pass that has just begun
            drop(open(folder.path()).await);
        }
        assert_eq!(ended(&open(folder.path()).await).await, State::Well);
    }

    /// The segments are written anew, some of them under the walk. Every statement that is held comes once, in order.
    #[tokio::test]
    async fn the_walk_misses_none_where_segments_are_written_anew() {
        let _sizes = super::super::upkeep::small_segments().await;
        let (folder, mark) = (tempfile::tempdir().unwrap(), [0xBB; 32]);
        let ceg = open(folder.path()).await;
        put(&ceg, &mark, 0..150).await;
        let store = &ceg.open.store;
        assert!(store.segments() > 5, "{}", store.segments());
        let erase = async |rows: Vec<u64>| {
            let rows: Vec<_> = rows
                .iter()
                .map(|n| decode_statement(&row(&mark, *n)).unwrap().row_id)
                .collect();
            let gone = ceg.statements("test", move |s| {
                for row in &rows {
                    s.erase(&mut s.lock(), row)?;
                }
                Ok::<_, Failed<crate::store::Error>>(())
            });
            gone.await.unwrap();
        };
        let files = files(folder.path());
        let held = || -> Vec<Number> {
            let all = store.feed(0, usize::MAX).unwrap();
            all.iter().filter(|h| !h.erased).map(|h| h.number).collect()
        };
        let mut anew = 0;
        for round in 0..3u64 {
            // half of each segment goes, and more in each round
            erase((0..150).filter(|n| n % 5 == round).collect()).await;
            let expected = held();
            let mut walk = Walk::from(&files, 0).unwrap();
            let mut seen = vec![];
            while let Some(found) = walk.next(seen.last().copied().unwrap_or(0)).unwrap() {
                seen.push(found.number);
                if seen.len() == 30 + 10 * round as usize {
                    let names = || segments(&files).unwrap();
                    let before = names();
                    for segment in 1..store.segments() {
                        store.tidy(segment).unwrap();
                    }
                    // else nothing is written anew under the walk, and this shows nothing
                    anew += names().iter().filter(|n| !before.contains(n)).count();
                }
            }
            assert_eq!(seen, expected, "round {round}");
            assert_eq!(pass_from(&ceg, 0), State::Well);
        }
        assert!(anew >= 10, "{anew} segments were written anew");
        // a pass that goes on in a later segment sees nothing of the earlier ones, and all behind them
        let first = Walk::from(&files, 3)
            .unwrap()
            .next(0)
            .unwrap()
            .unwrap()
            .number;
        assert!(first > 1 && held().contains(&first));
    }

    fn mended(ceg: &CegBackend) -> Vec<&'static str> {
        ceg.news().mended.iter().map(|m| m.what).collect()
    }

    /// An index of a release that did not know a kind of key, for each kind that these rows have. The next open finds it, makes the index
    /// again, says so, and the one after that has nothing to do.
    #[tokio::test]
    async fn an_index_that_lacks_a_key_is_made_again() {
        for kind in [2, 3, 6, 7, 17, 25] {
            let mark = [0xC0 | kind; 32];
            let folder = tempfile::tempdir().unwrap();
            blind_for(mark, Some(kind));
            let ceg = open(folder.path()).await;
            put(&ceg, &mark, 0..5).await;
            drop(ceg);
            blind_for(mark, None);
            let one = decode_statement(&row(&mark, 3)).unwrap();
            let target = Keys::target(&[3; 32]);
            let ceg = open(folder.path()).await;
            assert_eq!(mended(&ceg), ["the index", MENDED], "kind {kind}");
            let under = ceg.open.store.under(&target, 9).unwrap();
            assert_eq!(
                under.iter().map(|h| h.row).collect::<Vec<_>>(),
                [one.row_id.0]
            );
            drop(ceg);
            assert_eq!(
                mended(&open(folder.path()).await),
                Vec::<&str>::new(),
                "kind {kind}"
            );
        }
    }

    /// An index in order is left alone, and every place of the rows was decided.
    #[tokio::test]
    async fn an_index_in_order_is_left_alone() {
        let (folder, mark) = (tempfile::tempdir().unwrap(), [0xB1; 32]);
        let ceg = open(folder.path()).await;
        assert_eq!(
            at_open(&files(folder.path()), &ceg.open.store),
            Some(Seen::default())
        );
        put(&ceg, &mark, 0..200).await;
        // one is erased, and it is no fault that it is in no list
        let gone = decode_statement(&row(&mark, 199)).unwrap().row_id;
        let erased = ceg.statements("test", move |s| {
            Ok::<_, Failed<crate::store::Error>>(s.erase(&mut s.lock(), &gone)?)
        });
        assert_eq!(erased.await.unwrap(), 1);
        let seen = at_open(&files(folder.path()), &ceg.open.store).unwrap();
        assert!(
            seen.statements >= NEWEST && seen.lacks.is_none(),
            "{seen:?}"
        );
        assert!(seen.places >= 4 * seen.statements, "{seen:?}");
        // a text that a cut left in the log and nobody holds
        let left = [found(row(&mark, 900), 901)];
        assert_eq!(look(&ceg.open.store, &left).unwrap(), Seen::default());
        drop(ceg);
        assert_eq!(mended(&open(folder.path()).await), Vec::<&str>::new());
    }

    /// The sample is of the files alone: there is no store here. It has the newest each time, and others with another number.
    #[tokio::test]
    async fn the_sample_is_of_the_log_and_another_each_time() {
        let (folder, mark) = (tempfile::tempdir().unwrap(), [0xB2; 32]);
        let ceg = open(folder.path()).await;
        put(&ceg, &mark, 0..400).await;
        drop(ceg);
        std::fs::remove_file(folder.path().join("index")).unwrap();
        let all: Vec<Vec<u8>> = (0..400).map(|n| row(&mark, n)).collect();
        let which = |chance| -> std::collections::BTreeSet<usize> {
            let sample = sample(&files(folder.path()), chance).unwrap();
            let place = |s: &Vec<u8>| all.iter().position(|a| a == s).expect("one of them, whole");
            sample.iter().map(|f| place(&f.text)).collect()
        };
        let (one, other) = (which(seed(1)), which(seed(2)));
        assert_eq!(one, which(seed(1)));
        assert!(one.contains(&399) && other.contains(&399));
        let old =
            |s: &std::collections::BTreeSet<usize>| s.range(..300).copied().collect::<Vec<_>>();
        assert!(
            !old(&one).is_empty() && old(&one) != old(&other),
            "{one:?} {other:?}"
        );
        let many: std::collections::BTreeSet<_> = (0..300).flat_map(which).collect();
        assert!(many.len() > 350, "{} of 400", many.len());
    }

    #[test]
    fn a_statement_is_found_where_it_begins_and_where_it_ends() {
        let one = row(&[0xB3; 32], 1);
        assert_eq!(length_of(&one), Some(one.len()));
        for cut in 0..one.len() {
            assert_eq!(length_of(&one[..cut]), None, "{cut}");
        }
        let (one, two) = (found(one, 7), found(row(&[0xB3; 32], 2), 8));
        // what is no record: a text alone, as one statement can have another in it; and half a record
        let log = [
            &one.text[..],
            &record(&one),
            &[0; 40],
            &record(&two),
            &record(&one)[..900],
        ]
        .concat();
        let seen: Vec<Found> = statements_in(&log).collect();
        assert_eq!(seen, [one, two]);
        // lengths that no file has
        for b in [
            &[0x9b, 255, 255, 255, 255, 255, 255, 255, 255][..],
            &[0x5b, 255, 255, 255, 255, 255, 255, 255, 255],
            &[0xbb, 128, 0, 0, 0, 0, 0, 0, 1],
            &[0x9f, 1, 0xff],
        ] {
            assert_eq!(length_of(b), None);
        }
    }
}
