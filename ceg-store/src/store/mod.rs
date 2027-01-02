//! The store: the log, the index over it, and the one thing a caller uses.
//!
//! The log is the truth. Every change goes to the log first, is synced there, and only then is the index told
//! of it. The index is flushed seldom ([`Settings::flush_every`], and at [`Store::close`]): after a power cut
//! it is at an earlier commit, and opening reads the rest from the log.
//!
//! # What may be called from several threads
//!
//! Everything, on one `&Store`: it is `Sync` where its files, index and rule are. Reads never wait for each
//! other, and **no read waits for a sync**, but in the two cases below.
//!
//! | who | waits for |
//! |---|---|
//! | reads that ask the index alone: [`held`](Store::held), [`voices`](Store::voices), [`namers`](Store::namers), [`under`](Store::under), [`room`](Store::room), [`feed`](Store::feed), [`rows_from`](Store::rows_from), [`waiting`](Store::waiting), [`rows_under`](Store::rows_under), [`statements_from`](Store::statements_from), [`newest`](Store::newest), [`proof`](Store::proof), [`proofs`](Store::proofs), [`facts`](Store::facts), [`pieces`](Store::pieces), [`has_piece`](Store::has_piece) | a commit being applied to the index. Not a flush |
//! | reads that give bytes: [`statement`](Store::statement), [`row`](Store::row), [`read`](Store::read), [`fact`](Store::fact), [`piece_len`](Store::piece_len), [`read_piece`](Store::read_piece) | the same, and in the log the writes that overwrite one record or the moment a tidied segment changes its file |
//! | the same, where the first look is **in doubt** | the whole change under way, with its syncs |
//! | [`usage`](Store::usage), [`usage_facts`](Store::usage_facts), [`segments`](Store::segments) | the whole change under way, and changes wait for them |
//! | [`begin_copy`](Store::begin_copy) | a flush, and a tidying of a segment at its end. Only a tidying waits for it, from that end until `take_logs` is done |
//! | [`Copying::take_logs`] | the whole change under way. **All changes wait for it**, for as long as copying what was written since `begin_copy` takes |
//! | `check` (feature `check`) | the whole change under way. **All changes wait for it**, for as long as reading all of the log takes |
//! | changes, a flush among them | each other, and reads that are under way: of the index before a commit is applied to it, of any piece's bytes before a piece is removed. A tidying of a segment only for its beginning and its end; a second tidying for the first |
//! | [`PieceWriter`]'s own `write`, and the sync of its file at the beginning of [`finish_piece`](Store::finish_piece) | nobody: they work on a file of their own |
//!
//! **In doubt** is a read of the very thing that is being changed or was just moved: the row being erased, or one of its voices (some
//! of its voices are overwritten and others not yet), the fact being replaced, the piece being removed, a
//! statement whose segment was tidied since the index was asked, a fact or a piece whose record
//! [`tidy_facts`](Store::tidy_facts) is moving. The log's reader says "damaged" there, for it cannot know
//! better. So the changes are kept out, the index is asked again, and what is read then is so. What is really
//! damaged is read twice each time.
//!
//! The other case is **the index's file growing**: redb syncs it then, in the middle of a commit that is applied,
//! and every read waits. The file grows by doubling, so this is seldom, and seldomer as it gets larger.
//!
//! No read calls the caller back while a lock is held, so nothing called from a caller's loop can wait for
//! itself. That is why lists are given as a `Vec`, with a limit where they can be long. The [`Rule`] is called
//! with the log held and must not ask the store.
//!
//! The locks, in the order in which they are taken: one for whoever tidies; the log's, alone for a change and
//! shared by reads in doubt; the index's, alone only while a commit is applied. A flush holds the index's
//! shared. It is done with the log held alone, so no commit can wait for the index meanwhile, behind which new
//! reads would have to wait too.
//!
//! Whoever has to wait for the log's or the index's lock waits its turn (`turns.rs`), so that readers which come back at
//! once do not keep a change out as they do with std's `RwLock` alone, nor changes a read. **How long a change can wait
//! behind reads is not bounded by design**: before it has its turn they may pass it. The longest measured was 0.43 s, on a
//! busy Intel Mac with one reader that came back at once. Nor is it bounded the other way, how long a read can wait behind
//! changes that follow each other without a pause: 32 ms was the longest measured, on Linux with twice as many busy threads
//! as processors. Reads came through all the time.
//!
//! # What a read may see of a change under way
//!
//! A read finds things through the index, and the index is told of a commit after the log has synced it. So
//! nothing is seen that a power cut at that moment would take back:
//!
//! - **What was put** (a statement, a fact's new value, a piece) is not seen until it is safe, although the
//!   log's reader would find it a moment earlier: nobody knows its place before.
//! - **What was erased** can be seen as erased a moment before the index says so. The log overwrites a text only
//!   after the record of the erasure is synced, and an open after a power cut does the rest. A row is seen as
//!   erased whole or not at all.
//! - **What was replaced, deleted or removed** is seen as it was until the index is told, or the read is in doubt
//!   and waits for it.
//! - **What was moved** is the same bytes in either place, and the new place is told after it is safe.
//!
//! A proof is the exception: it is in the index alone, is seen at once, and is safe after the next flush. It is
//! only a cache.
//!
//! # After an error
//!
//! `Error::Invalid` changed nothing. After every other error of a change ask [`Store::is_stopped`]: if what the
//! disk holds is not known any more, the store has stopped, and every change gives `Error::Stopped` until it is
//! opened again. An error does not say that nothing was kept: the commit may be in the log, and opening again
//! shows it. A stopped store still answers reads of what was confirmed. Where the step that failed may be the
//! reason that something cannot be read, it says `Error::Stopped` and not that the thing is damaged.
//!
//! **A full disk refuses a change with `Error::Full` and does not stop the store:** nothing of that change is kept, and with
//! room again the same store takes it. The few places where it stops all the same are named in the log's own words
//! (`log/mod.rs`, "A full disk does not stop the log").
//!
//! **An error of the index does not stop the store**, nor does a panic of its engine: the index is only a cache, and the call
//! that met it makes it again from the log and is then answered (`again.rs`). Everybody else waits meanwhile, as long as
//! reading the whole log takes: 0.2 s for 20,000 statements of 600 bytes, 2.2 s for 200,000, 13 s for 1,000,000
//! (release build, a fast disk). Proofs are gone then. [`Store::index_news`] tells of it, from before it begins.
//! A making flushes the index: `flush_every` counts from there. If it fails twice in a row, what
//! needs the index gives `Error::IndexBroken` until the host says [`Store::index_try_again`], and the rest goes on.
//!
//! **A full disk does not cost the index.** If it finds no room for a flush its file is opened again and told what the log has
//! since; only proofs that were set since the flush before are gone. So reads are answered throughout, **as long as the rows since the last flush
//! fit into the index's cache**: with 1 MB and 8 MB they did in 24 of 24 tries, with none or 64 KB in none; and of 1,000,000 rows with no
//! free place in the file 53 commits of one row fitted into 8 MB, and not one commit of 100 rows. Where they do not fit, what needs the index gives
//! `Error::Full`, never a wrong answer, and [`Store::read`] goes on. Nothing is deleted for that. With room again the next call has the index back
//! by itself, and nobody has to do anything. What is stopped or missing, since when and why: [`Store::trouble`].
//!
//! **Nor does a full disk keep a store from being opened**, after a power cut or with new damage either. A sound index is not made again for
//! want of room: where what the log has more does not fit, the store is open and the index waits, as above. The notes that
//! something was lost take their room from what is kept for erasures. Three cases are left. An index that has to be made and finds no room:
//! [`Error::NoRoomForIndex`]. An index that has not been flushed once: the same. And [`Error::Full`], if nothing is left of what
//! is kept for erasures, or if the last word on a fact is lost and what the log has more does not fit: the index would say that there is no such fact.
//!
//! **What an open found is told at least once.** An open mends what it can, and the next one would find that sound. So it is written down before, in the file
//! `not-told`, and every open tells it: [`Opening::damage`], [`Opening::cut`] and [`Opening::index_broke`], each item once. The file goes with the
//! first change that is safe after an open, or with [`Store::close`]: then the host was there to read it. So an open that gives an error or is killed takes
//! nothing of it along, nor does a host that dies in its start. A host needs to do nothing for that; one that only reads and never closes is told each time.
//!
//! **What cannot be caught:** a panic in a program built with `panic = "abort"`, and a second panic during the first.
//!
//! So a program built that way compares the sums of its index at every open and refuses one that is a mix of two
//! times. After a power cut that can be a sound one, and it is made again. The proofs are gone with it, for the log has none, and the
//! host makes them again. And if the log has lost facts, the names that only that index had go too: [`Opening::facts_lost`]
//! turns true and [`Opening::counts`] rises, though nothing more is damaged.
//!
//! # Damage
//!
//! Bytes are served from the log, checked. A record that does not match its checksum is [`Text::Damaged`] or
//! `Error::Damaged`, never served, and a statement that is damaged is taken again when it is put again. Where
//! log and index differ about an erasure, the one that says "erased" is believed.
//!
//! # Where syncs are not kept
//!
//! Where the files say [`Durability::BestEffort`] an index that was not closed can hold old blocks that look
//! sound. So [`Store::close`] writes down where it ended, in the file `closed`, and an index without that word
//! for exactly this log is deleted before anything reads it, and made again.
use crate::{
    files::{
        noted::{Noted, Notes},
        Durability, File, Files,
    },
    index::{least_room, Commit, Fact, Index, Walk},
    log::{self, Aside, Damage, Log, Reader, Which, LOOSE, PIECES},
    turns::Turns,
    types::{At, Id, NoRule, Number, Position, Rule, Space},
    Error, Result,
};
use std::{
    any::Any,
    collections::HashSet,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, RwLockReadGuard, RwLockWriteGuard,
    },
};

mod again;
mod change;
#[cfg(feature = "check")]
mod check;
mod copied;
#[cfg(feature = "check")]
mod copy_check;
mod found;
mod losses;
mod lost;
#[cfg(feature = "mistakes")]
pub mod mistakes;
mod pieces;
mod read;

pub use again::{Broke, Halt, IndexNews, Trouble};
pub use change::Kept;
#[cfg(feature = "check")]
pub use check::Checked;
#[cfg(any(unix, windows))]
pub use copied::place_for_a_copy;
pub use copied::{Copied, Copying, FromACopy};
pub(crate) use copied::{FROM as FROM_A_COPY, NOTES as COPY_NOTES};
#[cfg(all(feature = "redb", feature = "check", any(unix, windows)))]
pub use copy_check::check_copy_in;
#[cfg(feature = "check")]
pub use copy_check::{check_copy, CopyChecked, NotRight};
use found::Found;
#[cfg(feature = "check")]
pub use found::{is_one_loss, not_told, NotTold};
pub use losses::Losses;
pub use lost::Counts;
pub use pieces::PieceWriter;
pub use read::{Text, Voice};

/// The files as the log gets them: the same ones, but that a copy hears what is written to them, and where a test plants a mistake.
#[cfg(not(feature = "mistakes"))]
type LogFiles<F> = Noted<F>;
#[cfg(feature = "mistakes")]
type LogFiles<F> = Noted<mistakes::MistakenFiles<F>>;

/// What only a store writes that was used: that something was lost, or that names of facts are on their way. A first open that
/// was cut short leaves none of these. It may leave the index and the notes of how far the logs go, so those say nothing by being
/// there, only by what is in them; so does the word of a close (`distrust`). An empty one says nothing either: a file that was deleted may come back so.
pub(crate) const NOTES: [lost::Word; 3] = [lost::LOST, lost::INDEXED, lost::STATEMENTS];
/// The index's file, as the design names it.
const INDEX: &str = "index";
/// Where the store ended when it was closed, on a disk that does not keep syncs.
const CLOSED: &str = "closed";
const CLOSED_MAGIC: [u8; 8] = *b"cegclose";

/// While the log is read into the index, so many statements are one commit of the index, and it is flushed
/// after so many of those.
const AT_ONCE: usize = 1024;
const FLUSH_WALK: u32 = 64;
/// So much more room there has to be at least before an index is made that found too little.
const MORE: u64 = 64 << 10;

/// How the store is set.
#[derive(Clone, Copy, Debug)]
pub struct Settings {
    /// How the log is laid out.
    pub log: log::Settings,
    /// The index is flushed after so many changes. More: less is written, and more is read again when a store
    /// that was not closed is opened. 0 is the same as 1.
    ///
    /// Measured with 1,000,000 rows (PROOF.md): a row that is not in the index's file costs the next open
    /// about 0.3 ms where the system still has the file in memory (a program that was killed), and 1 ms or
    /// more where it has not (a power cut). At 64 the index writes about a quarter more for each row than at
    /// 256. A host that calls [`Store::flush`] when it has nothing to do leaves few such rows.
    pub flush_every: u32,
    /// How many bytes of the index's pages are kept in memory; `None` is what the index takes by itself. Whatever
    /// opens the index goes by it only if it does so with [`Settings::open_index`], as [`Store::open_folder`] does.
    ///
    /// It changes no answer and nothing that is safe. With a small one more pages are read from the index's file again
    /// for each question and each change, and a change may write pages before the flush. With 100,000 rows and 64 KB instead of
    /// the 8 MB that are taken by itself, looking up a statement takes about 8 reads of the file instead of 2, and a put of one
    /// row writes about 280 KB instead of 57, five times as much; with 1 MB it is twice as much. More sizes are in the words of `RedbIndex::open_with_cache`.
    pub index_cache: Option<usize>,
    /// The time by the caller's clock, for the store has none and reads it as a number only, as `first_held`. It counts in one case: where the folder is a
    /// copy that is put back, it is written down as the time of that ([`FromACopy::put_back`]).
    pub now: u64,
    /// The mistake a test plants.
    #[cfg(feature = "mistakes")]
    pub mistake: Option<mistakes::Mistake>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            log: log::Settings::default(),
            flush_every: 64,
            index_cache: None,
            now: 0,
            #[cfg(feature = "mistakes")]
            mistake: None,
        }
    }
}

#[cfg(feature = "redb")]
impl Settings {
    /// Open the index on these files as it is set here. For [`Store::open`]: `|| settings.open_index(files)`.
    pub fn open_index<F: Files>(&self, files: F) -> Result<crate::index::RedbIndex<F>> {
        // it changes nothing: one that is of no use is deleted once it is written down why
        crate::index::RedbIndex::look(files, self.index_cache.unwrap_or(crate::index::CACHE))
    }
}

/// What opening found and did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Opening {
    /// Bytes cut off after the last whole commit: they were never confirmed.
    pub cut: u64,
    /// The index was made again from the whole log: it was gone, damaged, of another rule or of another log.
    pub index_made_again: bool,
    /// Why the index that was there could not be used, or broke in this open. `None`: it was used, or there was none, or it
    /// was sound and of another rule, or it was not looked at, on a disk that keeps no syncs. An index of another store and
    /// an older one of this store are not broken; they have a reason here all the same.
    pub index_broke: Option<Broke>,
    /// What is damaged in the part of the log that was read. With an index that was kept that is only what came after its
    /// last flush, and whether each older segment is there: a damage in the middle of one is not found, and what
    /// stands next to a missing one is not said. [`Log::look_through`] from the beginning tells all of it; it reads
    /// the whole log and writes nothing.
    ///
    /// A limit: damage in the last end record before the place that the index covers is told by no open that keeps its index, and the
    /// first one does not tell it either. Whoever reads a damaged record gets "damaged", and `Store::check` (feature `check`) names it. But not a wrong
    /// byte in the 16 of that end record's mark, which say nothing there: nothing is lost by it.
    pub damage: Vec<Damage>,
    /// Files of pieces that were being written or removed, now gone.
    pub loose: usize,
    /// The disk was full, and this open took room from what is kept for erasures, for it could not be finished without. What is missing there
    /// now says [`Trouble::reserve_missing`]: nothing, if the open gave it back.
    pub used_reserve: bool,
    /// **The log of this device's own facts lost confirmed records, and their keys are not known.** Then a fact, or a
    /// piece, that is not found may have been there.
    ///
    /// Where the keys are known the store says so key by key: a lost fact is in every list, and reading it says
    /// "damaged". An index knows the keys, and **one that is made again takes the names of the lost ones along from the old one**,
    /// whether the [`Rule`] is new or the index does not fit the log any more. So this counts only what no index can say:
    ///
    /// - all that is lost, if the index was gone, or damaged so that it cannot be read to its end;
    /// - what lies behind the place up to which the index was flushed: a segment of facts that is gone or lost its end, or
    ///   whose header is damaged (that also said how long the one before it was), and a record of which the key cannot
    ///   be read, or whose kind this program does not know. The **last** segment gone or shorter than the index knows
    ///   always counts, for there may have been more;
    /// - the note how far the facts go, if it is lost: nothing says what there was behind that place;
    /// - the facts begun anew ([`log::Settings::begin_lost_anew`]): what the index knew is named, and there may have been more.
    ///
    /// An index says which log it was made from, and nothing is taken from one of another store ([`Broke::OtherLog`]). A
    /// limit: where nothing of either log can be read, an index of another store would still give false names. And if
    /// the facts are lost whole and begun anew, and later the statements too, the store's own index looks like another
    /// one's. Then the names are lost, and this has been true since the first of the two.
    ///
    /// A lost fact that has an older value in the log is named by that also without an index: it is in the lists and reads
    /// "damaged". This may be true all the same, for next to it one without an older value may be lost.
    ///
    /// **So a fact that was deleted can read "damaged"**, if the record that said so is destroyed and no index is left: nobody
    /// can know then what the last word was. Its value never comes back by this. A caller that erased it sees a name it
    /// had erased, with no bytes.
    ///
    /// The same with an older index of this store, from a backup: see [`Opening::facts_named`]. A name with no bytes, never an old value.
    ///
    /// It does not count a damaged value whose key can be read, nor what a power cut left of a commit that was never
    /// confirmed ([`Opening::cut`]), nor damage in the statements.
    ///
    /// It stays true at every later open, for the keys do not come back: the store writes it down in a file `facts-lost`
    /// before the index can go past the place, on a full disk with room from what is kept for erasures. If nothing is left of
    /// that either, the open gives `Error::Full`.
    ///
    /// Nothing takes it back yet. When something does: who says "this is repaired" is Persist, at an operator's act; the
    /// store only records that it was said, when, and with what note. Before that a hole has to be given up
    /// ([`Store::tidy_facts`]), or the next open that makes the index again finds it once more. It errs to the careful side:
    /// what was given up counts, should the index be lost, also if each of its keys was written anew since.
    ///
    /// **What it cannot tell of**, for nothing says that it was there: a fact that was new in the last commits of the last
    /// segment, if that lost its end or is damaged there, and the index has not seen them, because it is gone too or
    /// was not flushed since. If the fact had an older value in the log, that one says it ([`log::Harm::LastWord`]). A power cut does not do that where syncs are kept. Where they are not ([`Store::durability`])
    /// whatever was confirmed last may be gone without a word.
    pub facts_lost: bool,
    /// **So many facts and pieces an index named that the log has not.** Each is in its list, and reading it says
    /// "damaged"; [`Store::losses`] names them. One that the log names itself, by an older value, is in [`Opening::damage`] and does not count here. A name means: lost, **or removed since that index was written. Which of the two is not known**, for the log has no
    /// word of a removal. The second is so only with an index of another time than its log: put back by hand, or from a copy that was made while the store ran.
    ///
    /// It is said as [`Opening::damage`] is: by the open that gives them to its new index and by every one after that, until the host has made its first change that is safe, or has
    /// closed the store in order. The names stay until each was put again or removed ([`Store::change`], [`Store::remove_piece`]). This and [`Opening::facts_lost`] are two things,
    /// and either can be there without the other: names, and that there may be more without one.
    pub facts_named: usize,
    /// **The log of signed statements lost records, and nobody knows which.** Then a statement, or a row, that is not found
    /// may have been there; ask others for it. [`Opening::damage`] says where, at the open that finds it.
    ///
    /// While an index is kept it knows the ids of what was lost before its last flush, and reading one says "damaged": that
    /// does not count. An index that is made again does not take them along. A damaged record whose head can be read does
    /// not count either, for its id is known.
    ///
    /// Also where both copies of a segment's header are damaged: they said how long the segment before was, or this one if it was tidied, so an end can be
    /// missing. It is said then though all may be there.
    ///
    /// It stays true at every later open: the store writes it down in a file `statements-lost`. Nothing takes it back
    /// yet. What it cannot tell of is as with [`Opening::facts_lost`].
    pub statements_lost: bool,
    /// How many losses that makes, of both, since this store was begun.
    pub counts: Counts,
    /// Files of bytes that no fact names. An open looks for them only if `facts_lost`: a file is made after the fact that
    /// names it is safe and goes before that does, so there is none unless that fact is lost. While an index is
    /// kept that names it, the file is known. What `facts_lost` cannot tell of, this does not find either.
    pub unrecorded: Unrecorded,
    /// The files of a log that was lost and begun anew ([`log::Settings::begin_lost_anew`]). They are told of at every
    /// open until [`Store::remove_aside`] removes them.
    pub aside: Vec<Aside>,
    /// **This store was put back from a copy** ([`Store::begin_copy`]), and when. Every open says it from then on, for good; of several the last one counts. A
    /// copy has an older state of everything: what was erased, deleted or replaced after it was made is there again.
    pub from_a_copy: Option<FromACopy>,
}

/// What an open says of files of bytes whose record was lost. The store neither removes them nor reads them again,
/// and the hash is not checked: it may be a whole piece, maybe the only copy of it, or one that was never finished.
/// [`Store::remove_piece`] removes one, and putting the piece again writes it anew.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Unrecorded {
    /// No facts are known to be lost, so nobody looked.
    #[default]
    Nothing,
    /// Facts are lost, and these files were found, in no order, each with its length. There may be none.
    Files(Vec<(Id, u64)>),
    /// Facts are lost, and this host cannot list its files, or that failed. There may be such files.
    NotKnown,
}

/// What only one at a time may change.
struct Writer<F: Files> {
    log: Log<LogFiles<F>>,
    /// Commits the index was told of since it was flushed.
    since: u32,
    /// What the index covered then.
    flushed: (Position, Position),
    /// Where the log ended when this store was opened, if that open told of something and the file with it is still there.
    told: Option<(Position, Position)>,
}

/// The store. See the module's own words for what may be called at the same time.
pub struct Store<F: Files, I, R> {
    files: Arc<F>,
    rule: R,
    settings: Settings,
    /// Held by whoever tidies a segment, for all of it.
    tidying: Mutex<()>,
    log: Turns<Writer<F>>,
    /// Reads the log while it is changed.
    reader: Reader<LogFiles<F>>,
    index: Turns<I>,
    broken: again::Broken,
    stopped: AtomicBool,
    /// What the log had of its reserve after the last change.
    reserve: AtomicU64,
    /// The pieces that are being written or removed.
    writing: Arc<Mutex<HashSet<Id>>>,
    /// A copy is being made.
    copying: AtomicBool,
    /// What the log writes while that is so.
    notes: Notes,
    #[cfg(feature = "mistakes")]
    mistaken: Arc<mistakes::MistakenFiles<F>>,
    /// Let go last.
    lock: Option<Box<dyn Any + Send + Sync>>,
}

#[cfg(all(feature = "redb", any(unix, windows)))]
impl<R: Rule> Store<crate::files::SystemFiles, crate::index::RedbIndex<crate::files::SystemFiles>, R> {
    /// Open the store in a folder of this system, which is made if it is not there. `Error::Locked`: it is
    /// open already, here or in another process.
    pub fn open_folder(folder: impl Into<std::path::PathBuf>, rule: R, settings: Settings) -> Result<(Self, Opening)> {
        let folder = folder.into();
        let files = crate::files::SystemFiles::new(&folder)?;
        let lock = files.lock()?;
        let index = || settings.open_index(crate::files::SystemFiles::new(&folder)?);
        let (mut store, opening) = Self::open(Arc::new(files), index, rule, settings)?;
        store.lock = Some(Box::new(lock));
        Ok((store, opening))
    }
}

impl<F: Files, I: Index, R: Rule> Store<F, I, R> {
    /// Open the store on these files, or begin one. Whoever calls this sees to it that nobody else has it
    /// open; [`Store::open_folder`] does that with a lock.
    ///
    /// `index` opens the index. It is called after the store has decided whether the file `index` can be
    /// trusted, so it must not have been opened before.
    ///
    /// An open removes the file of every piece that was not finished. A [`PieceWriter`] of an earlier store of
    /// this process does not stand in the way, also where a file that is open cannot be deleted: its file was
    /// closed when that store went.
    pub fn open(
        files: Arc<F>,
        index: impl FnOnce() -> Result<I>,
        rule: R,
        settings: Settings,
    ) -> Result<(Self, Opening)> {
        #[cfg(not(feature = "mistakes"))]
        let log_files = Arc::new(Noted::new(files.clone()));
        #[cfg(feature = "mistakes")]
        let log_files = Arc::new(Noted::new(Arc::new(mistakes::MistakenFiles::new(files.clone(), settings.mistake))));

        // before the index or the word of a close is touched
        log::refuse_newer(&*log_files)?;
        // and before anything is mended: a copy that is not whole is no store
        let from_a_copy = copied::at_open(&*files, settings.now)?;
        // what an earlier open found and did not tell, for it gave an error or was killed
        let mut found = Found::read(&*files)?;
        let mut opened = Self::open_now(files.clone(), log_files, index, rule, settings, &mut found);
        match &mut opened {
            Ok((store, opening)) => {
                store.opened_as_a_copy(from_a_copy, opening);
                let mut w = store.log.write().unwrap_or_else(std::sync::PoisonError::into_inner);
                w.told = found.is_told(&*files).then(|| w.log.covers());
            }
            // the error counts, also if there is no room for this: then what is new in it is not told
            Err(_) => _ = log::with_room(&*files, &mut || found.write(&*files)),
        }
        opened
    }

    fn open_now(
        files: Arc<F>,
        log_files: Arc<LogFiles<F>>,
        index: impl FnOnce() -> Result<I>,
        rule: R,
        settings: Settings,
        evidence: &mut Found,
    ) -> Result<(Self, Opening)> {
        distrust(&*files, &log_files, settings.log, &rule, evidence)?;
        let (had, free) = (room_for(&*files, 0), files.free_space().ok().flatten());
        // the log takes this first
        let kept = log::RESERVE_WHOLE.saturating_sub(size(&*files, "reserve"));
        let no_room = |rows| Error::NoRoomForIndex { at_least: more_than(free, had.max(least_room(rows))) + kept };
        let mut index = match index() {
            // How many rows there are only the log could say, and that is not opened for this: an open of it finds things.
            Err(Error::Full) => return Err(no_room(0)),
            index => index?,
        };
        let (mut a, mut b, version) = index.covers();
        let nothing = <(Position, Position)>::default();
        let (salts, tied) = (log::salts(&*log_files)?, Some(index.tied_to()));
        // An index of another store says nothing about this log: not how far it goes, and not which facts were lost. Where
        // nothing of either log can be read nobody can tell, and it may be the only one that has the names.
        let is_ours = salts == (None, None) || tied == salts.0 || tied == salts.1;
        let is_other = !is_ours && (a, b) != nothing;
        if is_other {
            (a, b) = nothing;
        }
        if let (Some(e), false) = (index.thrown_away(), evidence.making) {
            evidence.making = true;
            evidence.broke = Some(match e {
                // so an index says that its engine panicked
                Error::Invalid(_) => Broke::Panicked,
                e => again::why(e),
            });
        }
        let (mut log, found) = open_log(&log_files, settings.log, (a, b), &rule, evidence).map_err(|e| match e {
            // there is no index, so what is missing for the log is the least of it
            Error::Full if (a, b) == nothing => no_room(0),
            e => e,
        })?;
        // also if an index was being made here: this one is not that
        if is_other {
            evidence.is_not_ours(Broke::OtherLog);
        } else if found.index_is_older {
            evidence.is_not_ours(Broke::Older);
        }
        let mut opening = Opening {
            cut: evidence.cut(),
            aside: log.aside().to_vec(),
            used_reserve: found.used_reserve,
            ..Opening::default()
        };

        let salt = log.salts().0;
        let mut from = (a, b);
        // before the index is told of anything: once it covers a place, no open tells of damage there
        let covered = (b != nothing.1).then_some(b);
        let fits = !is_other && found.index_fits && version == rule.version();
        // without room for a note the open ends; if it has an index to make, that is the larger part of what is missing
        let next = log.next_number();
        let full = |e| match e {
            Error::Full if !fits || (a, b) == nothing => no_room(next),
            e => e,
        };
        // where the index is gone, what the one before it knew
        let knew = covered.or(evidence.asked);
        let mut news = lost::news(&log, (a, b), knew, !fits)?;
        // before the index can go past it, or is deleted
        evidence.add(&news.damage);
        // also what an open before this one found, and mended
        news.any |= evidence.losses().any(|d| lost::is_of_facts(d) && d.fact.is_none());
        let mut names = vec![];
        // they may not be in an index that was only begun
        if !fits || covered.is_none() || evidence.asked.is_some() {
            names = lost_names(&*files, &index, covered, &mut news, evidence)?;
        }
        write_evidence(&mut log, &mut opening.used_reserve, &*files, evidence).map_err(full)?;
        note(&mut log, &mut opening.used_reserve, &mut || write_down(&*files, &news)).map_err(full)?;
        opening.facts_lost = lost::is_said(&*files, lost::LOST)?;
        let mut by_index = names.len();
        names.append(&mut news.named);
        let (mut walked, mut waits) = (None, false);
        if fits {
            let brought = again::caught(|| {
                if tied != Some(salt) {
                    index.tie(salt)?;
                }
                let mut walked = follow(&log, &mut index, &rule, from, FLUSH_WALK)?;
                name_again(&log, &mut index, &names, by_index, &mut walked)?;
                flush_if_new(&index, from == nothing || !names.is_empty(), &walked)?;
                Ok(walked)
            });
            walked = match brought {
                // A sound index is not deleted for want of room. It is opened again below, as in a store that is open.
                Err(Error::Full) if covered.is_some() => {
                    if !names.is_empty() {
                        // that would not tell it of these, and it would say that they are not there
                        return Err(Error::Full);
                    }
                    waits = true;
                    // what the walk may have gone past is in the evidence
                    Some(Walked { damage: vec![], since: 0, something: false, loose: vec![], given: 0 })
                }
                // one that cannot be brought up to date is made again: it is only a cache
                Err(e) => {
                    if !matches!(e, Error::Full | Error::Stopped) {
                        evidence.broke.get_or_insert_with(|| again::why(&e));
                    }
                    None
                }
                Ok(walked) => Some(walked),
            };
        }
        let mut walked = match walked {
            Some(it) => it,
            None => {
                if fits && covered.is_some() {
                    news = lost::news(&log, (a, b), covered, true)?;
                    evidence.add(&news.damage);
                    names = lost_names(&*files, &index, covered, &mut news, evidence)?;
                    note(&mut log, &mut opening.used_reserve, &mut || write_down(&*files, &news)).map_err(full)?;
                    opening.facts_lost = lost::is_said(&*files, lost::LOST)?;
                    by_index = names.len();
                    names.append(&mut news.named);
                }
                (from, evidence.making) = (nothing, true);
                write_evidence(&mut log, &mut opening.used_reserve, &*files, evidence).map_err(full)?;
                let mut make = || {
                    again::caught(|| {
                        index.reset(rule.version())?;
                        index.tie(salt)?;
                        let mut walked = follow(&log, &mut index, &rule, from, FLUSH_WALK)?;
                        name_again(&log, &mut index, &names, by_index, &mut walked)?;
                        flush_if_new(&index, true, &walked)?;
                        Ok(walked)
                    })
                };
                make()
                    .or_else(|e| {
                        opening.index_broke.get_or_insert_with(|| again::why(&e));
                        make()
                    })
                    .map_err(|e| match e {
                        Error::Full => no_room(log.next_number()),
                        e => e,
                    })?
            }
        };
        if from == nothing && walked.something {
            (from, walked.since, opening.index_made_again) = (log.covers(), 0, true);
        }
        opening.counts = lost::counts(&*files)?;
        opening.statements_lost = opening.counts.statements > 0;
        // else the note says how many an open before this one gave
        if evidence.making {
            evidence.given = walked.given;
        }
        opening.facts_named = evidence.given;
        opening.damage = walked.damage;
        // not taken out: an error may still come
        found::add(&mut opening.damage, evidence.losses());
        opening.index_broke = evidence.broke.clone().or(opening.index_broke);

        let reserve = log.reserve();
        let store = Store {
            files,
            rule,
            settings,
            tidying: Mutex::default(),
            reader: log.reader(),
            log: Turns::new(Writer { log, since: walked.since, flushed: from, told: None }),
            index: Turns::new(index),
            broken: Default::default(),
            stopped: AtomicBool::new(false),
            reserve: AtomicU64::new(reserve),
            writing: Arc::default(),
            copying: AtomicBool::new(false),
            notes: log_files.notes.clone(),
            #[cfg(feature = "mistakes")]
            mistaken: log_files.files.clone(),
            lock: None,
        };
        if waits {
            store.mark_broken(&Error::Full);
            walked.loose = match store.keys(LOOSE, &[], usize::MAX) {
                // there is no room yet for what the log has more than it
                Err(Error::Full) => vec![],
                keys => keys?.into_iter().filter_map(|key| Id::try_from(key).ok()).collect(),
            };
        }
        opening.loose = store.remove_loose(&walked.loose)?;
        if opening.facts_lost {
            opening.unrecorded = store.unrecorded();
        }
        Ok((store, opening))
    }

    /// The loss of this log is judged: remove the files that are set aside ([`Opening::aside`]), if there are any. Until then
    /// every open tells of [`log::Harm::BegunAnew`]. The store
    /// itself never calls this. After an error or a power cut some may be left: the next open names them.
    pub fn remove_aside(&self, log: Which) -> Result<()> {
        self.changing(|w| {
            let removed = w.log.remove_aside(log);
            self.done(w, removed)?;
            // whoever judges a loss has heard of it: what the open found goes with the next step, as with a change
            w.told = w.told.map(|_| Default::default());
            Ok(())
        })
    }

    /// This is news and nothing depends on it, so an error here does not keep the store from being opened.
    fn unrecorded(&self) -> Unrecorded {
        let listed = self.log.read().log.unrecorded_pieces(&|space, key| self.at(space, key));
        match listed {
            Ok(Some(files)) => Unrecorded::Files(files),
            _ => Unrecorded::NotKnown,
        }
    }

    /// Remove the files of pieces that were not finished, or whose removal was not. On a full disk there may
    /// be no room to say so in the log: the store is open all the same, and the next open tries again.
    fn remove_loose(&self, loose: &[Id]) -> Result<usize> {
        for hash in loose {
            match self.changing(|w| self.remove_file(w, hash)) {
                Err(Error::Full) => return Ok(0),
                done => done?,
            }
        }
        let flushed = self.changing(|w| match w.since >= self.settings.flush_every.max(1) {
            true => self.flush_index(w),
            false => Ok(()),
        });
        match flushed {
            // the index waits for room, and the store is open
            Err(Error::Full) => Ok(loose.len()),
            done => done.map(|()| loose.len()),
        }
    }

    /// Whether an earlier error stopped the store: see "After an error" above. [`Store::trouble`] says why.
    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    /// What a sync promises on these files. With [`Durability::BestEffort`] what was confirmed may be lost
    /// when the power goes.
    pub fn durability(&self) -> Durability {
        self.files.durability()
    }

    /// Free bytes on the volume, if the host says.
    pub fn free_space(&self) -> Result<Option<u64>> {
        self.files.free_space()
    }

    /// Make the index safe as it is now, and the note of how far the log is confirmed. Nothing is lost without it: opening
    /// reads the log again from the index's last flush. After this, damage to anything confirmed so far is told of whatever
    /// else is lost, as after [`Store::note_the_end`], which costs less.
    pub fn flush(&self) -> Result<()> {
        self.changing(|w| {
            self.flush_index(w)?;
            w.log.note_the_end()
        })
    }

    /// Note how far the log is confirmed, and leave the index alone: two syncs of one small file, and nothing if that is
    /// noted already. A commit writes this note too, but does not wait for it, so it can be behind by up to 32 commits.
    ///
    /// **This is a duty of the host**, for the store has no clock: call this, or [`Store::flush`], a short while after
    /// the last change. After it nothing is behind, and damage to anything confirmed so far is told of also without the index.
    pub fn note_the_end(&self) -> Result<()> {
        self.changing(|w| w.log.note_the_end())
    }

    /// Close the store: flush the index and let the lock go. Dropping the store without this loses nothing,
    /// and the next open reads more of the log. The store is closed also when this gives an error.
    ///
    /// A [`PieceWriter`] that is not finished then is shut out, also when the store is only dropped: every
    /// call of it gives `Error::Invalid`, and the next [`Store::open`] removes what it wrote.
    pub fn close(self) -> Result<()> {
        let covers = self.changing(|w| {
            self.flush_index(w)?;
            w.log.note_the_end()?;
            // it goes with the next step, which every change ends with
            w.told = w.told.map(|_| Default::default());
            Ok(w.log.covers())
        })?;
        let Store { files, log, reader, index, lock, .. } = self;
        // the index writes once more when it goes
        drop(index);
        drop((log, reader));
        let done = match files.durability() {
            Durability::Synced => Ok(()),
            Durability::BestEffort => write_closed(&*files, covers),
        };
        drop(lock);
        done
    }

    /// The log, to change it. `Error::Stopped` after an earlier error, or if a thread panicked in a change.
    fn writer(&self) -> Result<RwLockWriteGuard<'_, Writer<F>>> {
        let w = self.log.write().map_err(|broken| {
            self.stop(Some(&Error::IndexBroken), &broken.into_inner().log);
            Error::Stopped
        })?;
        match self.is_stopped() {
            true => Err(Error::Stopped),
            false => Ok(w),
        }
    }

    /// The index, to ask it. Whoever wants the log too takes the log first.
    fn index(&self) -> RwLockReadGuard<'_, I> {
        self.index.read()
    }

    /// What the log did. If it stopped, so does the store.
    fn done<T>(&self, w: &Writer<F>, done: Result<T>) -> Result<T> {
        if w.log.is_stopped() {
            self.stop(done.as_ref().err(), &w.log);
        }
        done
    }

    /// Tell the index of a commit the log has synced, and flush it if it is time.
    ///
    /// The commit is kept, whatever becomes of the index: made again, it reads it from the log. If that fails too, the next
    /// call that needs the index says so, and not this one, whose change is done.
    fn tell(&self, w: &mut Writer<F>, commit: &Commit) -> Result<()> {
        match self.add(commit).and_then(|()| self.count(w)) {
            Err(Error::IndexBroken) => {
                _ = self.make_again(w, &mut false);
                Ok(())
            }
            done => done,
        }
    }

    fn add(&self, commit: &Commit) -> Result<()> {
        // whatever the error, the log has something then that the index does not know
        self.alter(|index| {
            index.add(commit).map_err(|e| match e {
                Error::Invalid(_) => Error::Stopped,
                e => e,
            })
        })
    }

    fn count(&self, w: &mut Writer<F>) -> Result<()> {
        w.since = w.since.saturating_add(1);
        match w.since >= self.settings.flush_every.max(1) {
            true => self.flush_index(w),
            false => Ok(()),
        }
    }

    /// Whether the index covers all of the log.
    fn is_told_all(&self, w: &Writer<F>) -> bool {
        let (a, b, _) = self.index().covers();
        (a, b) == w.log.covers()
    }

    /// The log may have taken back what it had begun: then there is nothing in it for the index but the position.
    fn tell_position(&self, w: &Writer<F>) -> Result<()> {
        if self.is_told_all(w) {
            return Ok(());
        }
        let (covers, covers_facts) = w.log.covers();
        self.add(&Commit { covers, covers_facts, ..Commit::default() })
    }

    fn flush_index(&self, w: &mut Writer<F>) -> Result<()> {
        self.tell_position(w)?;
        let covers = w.log.covers();
        // shared: reads go on, and nobody can want it alone, for that takes the log which is held here
        self.ask(|index| index.flush())?;
        self.index_works();
        (w.since, w.flushed) = (0, covers);
        Ok(())
    }
}

/// The facts that the old index alone still names, before it is made again. If it cannot say all of them, what is lost is
/// lost without a name. An open before this one may have asked it, and was killed while the index was made again.
fn lost_names<F: Files, I: Index>(
    files: &F,
    index: &I,
    covered: Option<Position>,
    news: &mut lost::News,
    evidence: &mut Found,
) -> Result<Vec<Fact>> {
    let indexed = lost::is_said(files, lost::INDEXED)?;
    let nothing_known = !news.any && !indexed && evidence.asked.is_none();
    if !evidence.has_all_names(news.has) {
        let names = covered.map_or(Err(Error::Stopped), |_| again::caught(|| lost::names(index, news)));
        if nothing_known && names.as_ref().map_or(true, Vec::is_empty) {
            return Ok(vec![]);
        }
        let (names, asked) = names.map_or((vec![], None), |names| (names, covered));
        evidence.has_asked(names, asked, news.has);
    }
    match evidence.asked {
        Some(covered) => {
            // up to there it knows better: a key that it does not have was deleted
            let behind = |at: &At| Position { segment: at.segment, offset: at.offset } >= covered;
            news.named.retain(|f| matches!(f, Fact::Put(_, _, at) if behind(at)));
            if !evidence.names.is_empty() {
                news.indexed.append(&mut news.held);
                // the names may be older than any damage that is still there
                news.indexed.push(lost::NO_PLACE);
            }
            Ok(evidence.names.clone())
        }
        None => {
            // but not those that the log itself still names
            let known = news.named_marks();
            news.lost.extend(lost::marks(files, lost::INDEXED)?.into_iter().filter(|m| !known.contains(m)));
            news.lost.append(&mut news.held);
            news.lost.push(lost::NO_PLACE);
            Ok(evidence.names.clone())
        }
    }
}

/// A note that an open has to write, with room from the log's reserve if there is no other. `Error::Full`: nothing is left of that, and
/// the open ends.
fn note<F: Files>(log: &mut Log<F>, used: &mut bool, write: &mut dyn FnMut() -> Result<()>) -> Result<()> {
    let mut tries = 0;
    let written = log.finish_open_with(&mut || {
        tries += 1;
        write()
    });
    *used |= tries > 1;
    written
}

/// Write down what is lost, before anything takes away what says it.
fn write_down<F: Files>(files: &F, news: &lost::News) -> Result<()> {
    let mut indexed = news.indexed.clone();
    indexed.extend(news.named_marks());
    lost::say(files, lost::INDEXED, &indexed)?;
    lost::say(files, lost::STATEMENTS, &news.statements)?;
    lost::say(files, lost::LOST, &news.lost)
}

/// An index that was made from the whole log is made safe at once.
fn flush_if_new<I: Index>(index: &I, is_new: bool, walked: &Walked) -> Result<()> {
    match is_new && walked.something {
        true => index.flush(),
        false => Ok(()),
    }
}

/// Put the names of lost facts into an index that was just made from the log, so that reading them says "damaged". So many of them, the first, an index gave; the
/// others are the log's own, and in the damage.
fn name_again<F: Files, I: Index>(
    log: &Log<F>,
    index: &mut I,
    names: &[Fact],
    by_index: usize,
    walked: &mut Walked,
) -> Result<()> {
    if names.is_empty() {
        return Ok(());
    }
    let mut facts = vec![];
    for (n, name) in names.iter().enumerate() {
        let Fact::Put(space, key, _) = name else { continue };
        match index.fact(*space, key)? {
            // the log has another value for it
            Some(at) if at.len > 0 => continue,
            // An open that was killed gave it that name already. It counts all the same
            _ => walked.given += usize::from(n < by_index && *space != LOOSE),
        }
        if *space == LOOSE {
            walked.loose.extend(Id::try_from(&key[..]).ok());
        }
        facts.push(name.clone());
    }
    let (covers, covers_facts) = log.covers();
    index.add(&Commit { covers, covers_facts, facts, ..Commit::default() })?;
    // so it is flushed, also if there is nothing else in it
    walked.something = true;
    Ok(())
}

/// Open the log. What it found lost in the facts and is about to write over is written down first: afterwards nothing
/// says it.
fn open_log<F: Files>(
    files: &Arc<F>,
    settings: log::Settings,
    covers: (Position, Position),
    rule: &dyn Rule,
    evidence: &mut Found,
) -> Result<(Log<F>, log::Opening)> {
    let (mut log, mut opening) = Log::open_saying(files.clone(), settings, covers, rule, &mut |damage| {
        // what an open before this one wrote down and did not mend is no new loss
        let known = evidence.damage.clone();
        evidence.add(damage);
        log::with_room(&**files, &mut || evidence.write(&**files))?;
        for d in damage.iter().filter(|d| d.kind != log::Harm::Cut && lost::is_of_facts(d)) {
            let what = lost::what_to_say(d);
            let mark = match known.contains(d) {
                true => lost::mark(d),
                false => lost::new_mark(&**files, what, d)?,
            };
            log::with_room(&**files, &mut || lost::say(&**files, what, &[mark]))?;
        }
        let statements = damage.iter().filter(|d| lost::hides_statements(d));
        let statements: Vec<_> = statements.map(lost::mark).collect();
        log::with_room(&**files, &mut || lost::say(&**files, lost::STATEMENTS, &statements))
    })?;
    // From its end on there is nothing to read: this is what opening it found, and no later open may find it.
    evidence.add(&log.look_through(log.covers(), &NoRule, &mut |_| Ok(()))?);
    write_evidence(&mut log, &mut opening.used_reserve, &**files, evidence)?;
    Ok((log, opening))
}

/// Before anything goes that says it. If there is no room for it the open ends here, and the next one finds it again.
fn write_evidence<F: Files, G: Files>(
    log: &mut Log<F>,
    used: &mut bool,
    files: &G,
    evidence: &mut Found,
) -> Result<()> {
    match evidence.is_news() {
        true => note(log, used, &mut || evidence.write(files)),
        false => Ok(()),
    }
}

/// So many bytes an index takes at least: as many as the file that is there, or what the rows take alone.
fn room_for<F: Files>(files: &F, next: Number) -> u64 {
    size(files, INDEX).max(least_room(next))
}

fn size<F: Files>(files: &F, name: &str) -> u64 {
    files.open(name, false).ok().flatten().and_then(|f| f.size().ok()).unwrap_or(0)
}

/// How much to ask for, if an index needs so much at least and that was free and not enough. **Always more than there was**: a host that
/// frees what it is told gets on each time. And much more, for each try reads the log: three times as much, and five times if that was
/// not enough either. So the third round has 15 times the least. A row that names none takes up to 2.4 times that, one that names 8 others
/// some 10 times, one that names 16 some 19.
fn more_than(free: Option<u64>, least: u64) -> u64 {
    match free {
        Some(free) if free / 2 >= least => free.saturating_mul(5),
        Some(free) if free >= least => free.saturating_mul(3).max(MORE),
        _ => least,
    }
}

/// Ask the word of the last close, if there is one, whatever the volume promises now: it may have been written on another. And where syncs are not
/// kept, delete an index the store was not closed with, before anybody reads it.
///
/// For that the log is opened once before it is opened for good. What it finds damaged and mends then is not
/// found again, so it is in the evidence.
///
/// The word and the index are two that know how far the log went. An error leaves both as they are, for nobody has written down then what they say.
fn distrust<F: Files>(
    files: &F,
    log_files: &Arc<LogFiles<F>>,
    settings: log::Settings,
    rule: &dyn Rule,
    evidence: &mut Found,
) -> Result<()> {
    let closed = read_closed(files)?;
    // the system's files know what a sync promises only once a file that is there was opened
    let is_there = files.open(INDEX, false)?.is_some();
    let trusted = files.durability() == Durability::Synced || !is_there;
    // the log may have gone on after that close, or have lost its end
    let same = match closed {
        Some(covers) => open_log(log_files, settings, covers, rule, evidence)?.0.covers() == covers,
        None => trusted,
    };
    // after damage it is not sure either that the index has the places of the files that were kept
    // what an open before this one wrote down counts too: the word is still there, so none has got through since
    // (that a log was begun anew is told at every open, and it is no news; but once only, where it may have been a first open that was cut)
    if !same || closed.is_some() && evidence.losses().any(|d| d.kind != log::Harm::BegunAnew) {
        files.delete(INDEX)?;
    }
    // The word counts once. It goes when what it alone could say is written down, and before anybody touches the index
    lost::take_away(files, CLOSED)
}

fn write_closed<F: Files>(files: &F, covers: (Position, Position)) -> Result<()> {
    let mut b = CLOSED_MAGIC.to_vec();
    for n in [covers.0.segment, covers.0.offset, covers.1.segment, covers.1.offset] {
        b.extend(n.to_le_bytes());
    }
    b.extend(crc32fast::hash(&b).to_le_bytes());
    let f = files.open(CLOSED, true)?.ok_or(Error::Invalid("a file layer that makes no file"))?;
    f.write_at(&b, 0)?;
    f.sync()
}

/// The word of the last close, for a tool that looks at a folder: how far the statements and the facts went. It changes nothing.
#[cfg(feature = "check")]
pub fn closed_at<F: Files>(files: &F) -> Result<Option<(Position, Position)>> {
    read_closed(files)
}

/// Where the store was closed, if it was.
fn read_closed<F: Files>(files: &F) -> Result<Option<(Position, Position)>> {
    let Some(f) = files.open(CLOSED, false)? else { return Ok(None) };
    let mut b = [0; 28];
    let n = f.read_at(&mut b, 0)?;
    let (said, crc) = b.split_at(24);
    if n < b.len() || said[..8] != CLOSED_MAGIC || crc != crc32fast::hash(said).to_le_bytes() {
        return Ok(None);
    }
    let n = |i: usize| said[8 + i * 4..12 + i * 4].iter().rev().fold(0, |n, b| n << 8 | u32::from(*b));
    Ok(Some((Position { segment: n(0), offset: n(1) }, Position { segment: n(2), offset: n(3) })))
}

/// What was read from the log into the index.
struct Walked {
    damage: Vec<Damage>,
    /// Commits the index was told of since its last flush.
    since: u32,
    /// There was a commit with something in it.
    something: bool,
    /// The files of pieces that are none.
    loose: Vec<Id>,
    /// So many names of lost facts were given to the index, if it was made again.
    given: usize,
}

/// Read the log into the index from `from` on.
fn follow<F: Files, I: Index, R: Rule>(
    log: &Log<F>,
    index: &mut I,
    rule: &R,
    from: (Position, Position),
    flush_every: u32,
) -> Result<Walked> {
    let (mut since, mut something) = (0, false);
    let mut add = |index: &mut I, commit: &Commit| {
        index.add(commit)?;
        since += 1;
        if since >= flush_every {
            index.flush()?;
            since = 0;
        }
        Ok::<_, Error>(())
    };
    // commits of statements alone are put together: the index has every one of them or none
    let mut together: Option<Commit> = None;
    let damage = log.walk(from, rule, &mut |commit| {
        something |= !only_entries(&commit) || !commit.entries.is_empty();
        if let Some(before) = &mut together {
            if only_entries(before) && only_entries(&commit) && before.entries.len() < AT_ONCE {
                before.entries.extend(commit.entries);
                (before.covers, before.covers_facts) = (commit.covers, commit.covers_facts);
                return Ok(());
            }
            add(index, before)?;
        }
        together = Some(commit);
        Ok(())
    })?;
    if let Some(last) = &together {
        add(index, last)?;
    }
    let (a, b, _) = index.covers();
    if (a, b) != log.covers() {
        return Err(Error::Invalid("an index that does not follow the log"));
    }
    let mut loose = vec![];
    index.facts(LOOSE, &[], &mut |key, _| {
        loose.extend(Id::try_from(key).ok());
        Walk::On
    })?;
    Ok(Walked { damage, since, something, loose, given: 0 })
}

fn only_entries(c: &Commit) -> bool {
    c.erased.is_empty() && c.erased_voices.is_empty() && c.facts.is_empty() && c.moved.is_empty()
}

/// A space a caller may use: the log keeps two for itself.
fn callers(space: Space) -> Result<()> {
    match space {
        PIECES | LOOSE => Err(Error::Invalid("a space the log keeps for itself")),
        _ => Ok(()),
    }
}
