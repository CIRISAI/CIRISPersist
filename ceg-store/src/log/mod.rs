//! The log: signed statements and this device's own facts, in order of arrival. It is the truth; the
//! index is made from it.
//!
//! The log does not know the index. Every change returns an [`index::Commit`](Commit) for it, and where
//! the log needs an answer from it (where a fact is now), the caller passes a function.
//!
//! # Files
//!
//! ```text
//! log-00000001 ...    segments of statements, numbered from 1 without a hole
//! log-00000001-b      the same segment after it was tidied (then again without "-b", and so on)
//! own-00000001 ...    segments of this device's own facts; the first ones go when they are tidied
//! tidying             which segment was tidied last, and under which name
//! own-first           the number of the first one, once that is not 1
//! bytes/ab/<hash>     one large piece of bytes, by its hash in hex, whose first byte is ab
//! ```
//!
//! # A segment
//!
//! 1024 bytes of header, then records to the end of the file. The header is there twice, at 0 and at 512:
//!
//! ```text
//! "cegstor1" · kind u32 (0 statements, 1 own facts) · segment u32 · generation u32 (how often tidied)
//! · where the segment before it ended u32 · salt u64 · next number u64
//! · where this one ends u32, once it was tidied · crc u32
//! ```
//!
//! A segment is begun when a commit no longer fits into the one before. Its header is written and synced
//! by itself, so a file with more than a header has a whole one, or a damaged one, never half of one.
//! A commit larger than a segment gets a segment of its own.
//!
//! # A record
//!
//! Numbers are little-endian. A record begins at a multiple of 8.
//!
//! ```text
//!  0 magic u8 (0xCE) · kind u8 · 0 u16
//!  4 length u32 of the whole record        8 length u32 of the head, with its fields
//! 12 length u32 of the body               16 crc u32 of the body
//! 20 crc u32 of the head: over the salt, the segment, the offset and the head without this and the mark
//! 24 mark, 16 bytes: zeros, or once the body is overwritten
//!       1 u32 · length u32 of what is kept of the body · crc u32 of that
//!       · crc u32 over the salt, the segment, the offset and the 12 bytes before
//! 40 fields by kind, zeros to a multiple of 8, then the body, zeros to the record's length
//! ```
//!
//! | kind | fields | body |
//! |---|---|---|
//! | 1 statement | number u64, first held u64, statement id, row id | the statement |
//! | 2 put a fact | space u16, key's length u16, the old value's place, key | the value |
//! | 3 delete a fact | the same | |
//! | 4 erase | row id | for each statement of it: place, length u32, what is kept of it |
//! | 5 erase one voice | number u64, row id | the same, for that one |
//! | 6 a segment was tidied | segment u32, its new generation u32 | |
//! | 7 end of a commit | where the commit begins u32, how many records u32, next number u64 (also for facts) | |
//! | 8 nothing can be read here | | zeros |
//!
//! A record that was tidied after its body was overwritten has a body of 0 bytes with the checksum
//! 0xffffffff, which no such body has. Only its mark says what it is.
//!
//! A mark of a statement or a fact that is neither zeros nor sound may be half of one. So that record is damaged, also if
//! its body is whole: it is told of by its id or its key, it is not served, and its bytes stay where they are.
//!
//! A place is segment u32, offset u32, length u32. The mark is the only part that changes after it was
//! written, and with it the body. A record of its own at the end, in place of a `last` byte in each, lets
//! a position in the log be checked and the next number be known by reading 56 bytes.
//!
//! The salt is drawn when a log is made. With it and the place in every checksum, a statement that has the
//! bytes of a record in it is never taken for a record, wherever the reading begins.
//!
//! # A newer program
//!
//! The last byte of `cegstor1` is the format's number. A program refuses a log with a higher one
//! ([`Error::Newer`]) before it writes anything, for it would do harm where it does not understand. So these stay for
//! ever: the first 8 bytes of a header, its length of 48 bytes, twice, and the checksum in its last 4.
//!
//! **What raises the number:** whatever an older program would answer wrongly or destroy. Above all a new kind of
//! record that asks for work beside itself. To an older program such a record is one it does not know: it keeps it and
//! says that something is damaged, but if a cut came before that work was done it never does it. Kind 5 would
//! have raised it, had there been a release before it: a program without it cuts a last one off as a torn end, finds
//! the overwritten voice, and says of the whole row that it is erased. Kind 4 and, for the old values, 2, 3 and 6
//! are of that sort too. Kinds 1 and 7 no program can do without. A new kind that only says something does not raise it.
//!
//! **Whoever raises it** also begins a new segment at the first open of a log whose newest one has a lower number, so
//! that nothing of the new format is behind an old header, and the newest segment always has the highest number of all.
//! That is not built, for there is no lower number yet.
//!
//! # What makes it safe
//!
//! - **A commit is one write and one sync**, and is confirmed after the sync. The next one is written only
//!   then. So at open: whatever is damaged before a whole commit was confirmed, is kept and is reported;
//!   what follows the last whole commit was never confirmed, and is cut off, but for what `confirmed` or the index
//!   says: see "Up to where it is confirmed".
//! - **An open is the same the second time.** Two things would be lost to the next open, so the log itself is made
//!   to say them. A last segment with more than a header, and without a sound one, is damaged and not half begun:
//!   it stays as it is, and the log goes on in a new one. If the first header of all is the damaged one, the
//!   other log's says the salt. Before the first commit of facts goes an empty one of statements, if that log has
//!   none: so a header alone and no log of facts is a first open that was cut short. And what only
//!   the index knows to be confirmed is noted in `confirmed` too.
//! - **What a commit asks for beside itself is done before the next commit**: overwriting an erased body
//!   or a replaced value, removing a file. So at open it is enough to do it again for the last commit, and
//!   only if the index has not seen that one, as it is told after all is done.
//! - **A sync that failed** may leave bytes that can be read and are not on the disk. The log stops
//!   ([`Error::Stopped`]), and the next open writes the last commit once more before it is believed.
//! - **A full disk does not stop the log.** What did not fit of a commit is cut off again, a segment that was begun for it
//!   goes too, and that is synced: then the log is as it was, the change is refused with [`Error::Full`], and the next one is
//!   taken once there is room. Ask [`Log::is_stopped`]. **It stops all the same** where that cutting off fails; where the commit was made and what
//!   follows it found no room: overwriting an erased or replaced text, or an old file's end (only on file systems that need
//!   room to write over old bytes); and where a sync says that there is no room, as after any sync that failed
//!   (`Error::Io`). No step is refused half done without a word: [`Log::begin_piece`] gives the commit that was made beside the error.
//! - **Tidying** writes the segment under its other name while the log goes on with the old one. Which
//!   file that is stands in `tidying` before it is begun. Its header is written last, after a sync, so a file
//!   with a header is whole. The log's word that it is done (kind 6) makes it the segment, and the old file is
//!   removed before the next commit. At open: if both files are there and that word is the last commit, the
//!   old one goes; otherwise the new one. What is erased meanwhile is overwritten in both.
//!   Without a sound copy of `tidying` the open looks at every segment. If one has two files the same rule
//!   holds, the shorter file being the new one, and the open tells of damage; the note is written again.
//!   Where syncs are not kept a deleted file may be back at any time: so if the new file is whole, the word is
//!   looked for in all of the log, and segments that were tidied before the one in `tidying` are looked at too.
//!   If the old file is back and the new one lost, the open tells of damage and the index is made again.
//!   If that word was the last commit and is damaged, it is cut off like one never confirmed. The old file
//!   being gone shows that it was there, and it is written once more.
//!   The word stays when the segment that it is in is tidied itself, as the record of an erasure does: 112 bytes with the
//!   end of its commit. So an index of an earlier time, from a backup or a copied folder, is told of all that
//!   has moved since, however often. And an index that covers a place inside a segment that was tidied since is not gone on with.
//! - **A file that goes is first cut to nothing and synced**, for a deletion may be undone by a power cut.
//!   One that comes back is empty, and an empty file is not a segment. A piece of bytes that is removed is
//!   overwritten before that.
//!
//! # When the record of an erasure is damaged
//!
//! The statements it overwrote say by their marks that they are erased. In the middle of the log the walk
//! tells the index of their numbers at the place of the damage. At the end of the log, where such a commit looks
//! like one never confirmed and is cut off, the open finds the marks and writes a record for each. The other voices
//! of the row are none of its business: whether it was the row or one voice that was erased, what was overwritten is
//! erased, and nothing else.
//!
//! # Who reads while the log is written
//!
//! A [`Reader`] shares with the log the open segments and where the confirmed part ends. That end moves only
//! after a commit's sync. Readers are kept out by a lock of its own for: the writes that overwrite one
//! record (an erased statement, a replaced or deleted fact), and the moment in which a tidied segment changes
//! its file or a segment of own facts goes. There is no sync in any of them. Whoever waits for that lock waits its
//! turn (`turns.rs`), so readers that come back at once do not stop the log. How long one change can wait behind reads
//! is not bounded by design: before it has its turn they may pass it.
//!
//! No file is deleted while somebody has it open, for not every system can do that and let the name be used
//! again. A segment's file that goes is not opened by a reader any more; the removal of a piece waits for the
//! reads of pieces under way, and nobody begins one of a piece that is going.
//!
//! # What is told of when it is gone
//!
//! A segment that lost its end: the next one says how long it was, or it does itself once it was tidied. A
//! segment that is gone, between others or at the end: `newest-log` and `newest-own` say which one is the newest.
//! The end of the last one, if the index has seen more or `confirmed` says so. `own-first`, which is found again, and the
//! two notes, which are written again. **Not told of**, for nothing says that it was there: both logs with all else. And if such a note is lost with segments: those at
//! the end, and what is behind 8 in a row. The file of a piece that is gone is told of by whoever reads the piece.
//!
//! **A log whose headers are all lost is not lost**, if its records are there. The number (salt) that each checksum needs is in every
//! header, in those of the other log, and in the words of `confirmed`. The newest of these words is used if a second place says the
//! same number, and only if a sound record proves it; so a word of a log that was lost before this one was begun brings nothing back.
//! Each lost header is told of where the log is read from its beginning, and that of the last segment at every open.
//!
//! # An open destroys no witness before its word is safe
//!
//! What an open finds and mends the next one does not find. So nothing is mended, cut off or deleted before the caller was told of it
//! ([`Log::open_saying`], also of what is no loss: [`Harm::Cut`]), and nothing that says of something else that it was confirmed goes before
//! that is said elsewhere, and synced. Each place in an open that cuts, overwrites or deletes, what it witnessed, and where that is safe by then:
//!
//! - *What is behind the last whole commit, cut off:* that the commit before it was confirmed, for the next one is written only then. That commit is
//!   written once more and synced, then `confirmed` says so in its three places. How much it was is told before.
//! - *The same, if it looks like an erasure or like the word of a tidying:* that it may have been one, confirmed and then damaged. It stays until that is said
//!   once more behind it, all voices in one commit. If an open ends before that commit is whole, the marks of the statements say it: the walk looks for them.
//! - *The file from before a tidying, deleted:* that the new one is finished. The word that it is is in the log, or it is said once more first. The new file
//!   that was not finished is deleted too: the old one has all that it has.
//! - *The old file is back where syncs are not kept, and the new one is lost:* overwriting in it what was erased since destroys only what is erased.
//!   That the file is lost is told before.
//! - *The last commit, written once more, and its header with it:* nothing, these are the same bytes. A header is written from its other copy.
//! - *`own-first`, `newest-log`, `newest-own` and `tidying`, written again:* that they were hurt. That is told before, where it may hide a loss.
//! - *The places of `confirmed`, overwritten:* how far the log went. If it ends before that now, the end that is lost was told of, and the
//!   header of a segment that is begun behind it says it at every open. The first two are synced before the third is touched.
//! - *A segment begun anew:* its file has no commit, or it would be the last one. A log begun anew behind a lost one takes the next numbers, and
//!   no file of the lost one is touched.
//! - *Overwriting what the last commit erases or replaces:* the text itself, and that is what was asked for. The commit was synced.
//! - *The reserve, cut:* that a disk was full. [`Opening::used_reserve`] is told by the open that did it, and if that is killed by none.
//!
//! On a disk with no room at all, also not in the reserve, an open gives [`Error::Full`] and has cut off nothing.
//!
//! One of the two logs lost whole is more than that: the open refuses, until the caller says to go on without it
//! ([`Settings::begin_lost_anew`]). That it was there is known from the index, from the other log, and from
//! `own-first`, `tidying` and the two notes, so the answer is the same without the index, but where both logs are gone
//! and these files with them. If all of these are gone too, the
//! folder is listed once before a store is taken for new, and a segment behind the first says that it was used. **Two gaps
//! stay:** a host that cannot list its files, and a folder where only the first segments are left with a header alone, as
//! a first open that was cut short leaves it. Pieces that are there say nothing. Where syncs are not kept a
//! note that names the first segment says nothing either: the first open of all may leave it alone.
//!
//! # How far a log goes
//!
//! `newest-log` and `newest-own`: the number of the newest segment of each, twice, at 0 and at 512, as in `own-first`:
//!
//! ```text
//! "cegnewst" · kind u32 (0 statements, 1 own facts) · segment u32 · crc u32 of the 16 bytes before
//! ```
//!
//! Written once the header of that segment is safe and before anything is written behind it. So it is never ahead of
//! what was there, and behind by one segment at most, which has no commit yet: an open looks at the next 8 numbers too.
//!
//! `own-first` is written after `newest-own` names the segment that the facts were moved to, and that order has to stay: `own-first` hides what was
//! before it, and does not say where to it went. If that segment is lost, `newest-own` alone says so.
//! `own-first` says where the facts begin, once their first segments are given up: "cegfirst" · the lowest number that
//! may still be there u32 · the first segment u32 · crc u32, twice too. `log-first` is the same for the statements, and
//! is there only if their log was begun anew behind the files of one that was lost.
//!
//! What is before the first segment is no part of the log. A segment of facts that was given up is removed, and again at
//! each open if it comes back: after a power cut, and if somebody puts it there, for nothing tells the two apart. **So old
//! files are brought back only into a copy of the store.** The files of a lost log are set aside: they stay, and nothing reads them. Until
//! somebody says that the loss is judged the note begins with "cegaside" in place of "cegfirst", also if no file was left,
//! and every open tells that the log was begun anew. A segment given up later is told apart from them by
//! its header, for a log is lost only if none of its headers is sound. If that note is lost, the
//! first segment of a log begun anew still says that it is one (its "where the segment before it ended" is 0xffffffff),
//! and the note is written again.
//!
//! # Up to where it is confirmed
//!
//! A commit that is damaged at the end of the log looks like one that was never finished. The index knows better, if it
//! is there. So after each commit's sync the log notes in the file `confirmed` how far it goes now:
//!
//! ```text
//! "cegsures" · kind u32 (0 statements, 1 own facts) · segment u32 · offset u32 · salt u64 · crc u32 of the 28 bytes before
//! ```
//!
//! Three times for each log, 512 bytes apart. A sync after each would cost as much as the commit. So one place is
//! written anew by each commit **without a sync**, and the other two are left alone. **After 32 commits** that word is
//! written to one of the two as well, both are synced, and the one that was left is the next to be written. That is one
//! sync more for 32 commits of a log, and the best of the three is behind by 32 commits at most, the oldest by 64. If a
//! commit cannot write its word that is counted ([`Log::words_missed`]) and no error: the commit is safe, and the next
//! one writes a word again. At the end of
//! an open and after [`Log::note_the_end`], which a close calls, all three say where the log ends, and are safe: then
//! one place that is left whole is enough. So it is never ahead of what was confirmed, and may be behind if the power
//! goes. At open:
//!
//! - nothing before that place, or before the one that the index covers, is cut off: it stays, and each walk tells of
//!   what is damaged there. If the file ends before it, the log goes on in a new segment, whose header says so for
//!   ever;
//! - what is behind it and is not whole is cut off without a word: that is what a power cut leaves. But a power cut
//!   leaves a part of one commit at most. So if the end of a commit can be read there, all before that commit stays;
//!   and if a fact names the place of its older value there, so does all up to that value;
//! - if no such word is sound, nobody knows, and nothing is cut off. That the words are lost is told once, as any note
//!   that is lost, and they are written again. **This alarm can be false**: the file may have ended later, or not. It is
//!   told only if all three words of a log are lost and the index does not cover its file to the end, whether it is gone or
//!   only behind; and where syncs are not kept a power cut alone can do that.
//!
//! **What is left:** commits that were confirmed so shortly before the power went that their words did not arrive, and
//! that are damaged as well before an open has ended, without an index that has them. They are cut off in silence if
//! nothing in them can be read that says that there were several. **They are 32 of each log at the most**, and fewer
//! after a flush ([`Log::note_the_end`]); and only a power cut, damage to just those and no index, all three together,
//! do it. After a kill, or in a store that was not flushed, one place alone may have the newest word: then damage to that place and
//! to the last commit does the same, if no index has it. Where syncs are not kept the word may arrive and the commit not: then something that was confirmed is lost,
//! and the walk says so.
//!
//! # What no erasure would reach
//!
//! An erasure overwrites the places that the index has. So what no index can have is in no file: a walk writes over
//! bytes that are no record (it tells of them, each time), and over what a cut left of a text behind a mark that
//! says "overwritten". A text behind a head with one wrong bit is gone with that. Two things are left alone: a sound record of a kind that this program
//! does not know, for a newer one wrote it, and a file whose own header says that it is of another log.
//!
//! Before any of that is written over it is read once more, and if something sound is found in it the walk is an error: whoever was told of it would not have
//! what is there.
//!
//! What is written there is a record of kind 8, and so is what an erasure writes where the head cannot be read. It says
//! that the log did this. **Zeros without it are damage** like anything else, for the log did not write them: a
//! tidying stops there. It goes past a kind 8, and of one among the statements it keeps the head, so that an index
//! made from the log later is told that something is missing there. Of one among the facts nothing stays.
//! For among the facts it is written in two cases only: where a value was to go, and by a walk, which tells whoever
//! makes an index that facts are lost. A program that does not know kind 8 yet tells of it as damage and leaves it.
//!
//! What a commit asks for beside itself is done once more if nothing says that it was done. An erasure only if
//! nothing sound is behind it: else it was done, and its places may be those of a file from before a tidying. And it is
//! done by the open, before a walk tells of its row, so that two opens tell the same. If its list of places cannot be read,
//! the texts are found by the row that its head says, and whatever has no sound head before it goes too, for it may be one of them: that is told like any other
//! damage, before it is written over. **Nobody is told of an erasure, or of a fact that was replaced, before the text is gone:**
//! a read can go wrong in the open and not in the walk, so where the open could not read what is confirmed to its end, the walk does what
//! the last commit asks for too, and tells of it after that. What is kept of an erased
//! statement is read where the statement is: if that is damaged, every open says so, and the row is under none of its
//! names and keys, though the record of the erasure may still have them.
//!
//! # What erasing leaves
//!
//! The record's head (its ids, its number, when it was held) and what the rule read from the statement
//! at that time, so that the row keeps its place in every list also when the index is made again. This is
//! written where the body was. Of a fact that is deleted or replaced the value goes at once; its key stays in the head
//! of the record that put it and in that of the delete, until [`Log::tidy_facts`] gives up their segments.
//! Overwriting and cutting say nothing about blocks the file system or the flash no longer uses: tidying frees the
//! old file's blocks without overwriting them.
mod chain;
mod pieces;
mod reader;
mod record;
mod reserve;
mod scan;
mod shared;
mod tidy;
mod walk;

use crate::{
    files::{Durability, File, Files},
    index::{Commit, Fact},
    turns::Turns,
    types::{At, Entry, Id, NoRule, Number, Position, Put, Rule, Space},
    Error, Result,
};
pub(crate) use chain::{refuse_newer, HEADER};
use chain::{Chain, Found, Kind, New, Place};
pub use pieces::PieceWriter;
pub(crate) use pieces::{hash_of as piece_of, name as piece_file};
pub use reader::Reader;
use record::{Body, Head, Target, What};
pub(crate) use reserve::with_room;
pub use reserve::RESERVE_WHOLE;
use reserve::{Mark, Use};
use scan::{Hole, Item};
use std::{
    collections::{HashMap, HashSet},
    hash::{BuildHasher, Hasher},
    sync::{Arc, Weak},
};
pub use tidy::{Tidying, Usage};

/// The space in which the log keeps what it knows of each large piece of bytes, by hash.
pub const PIECES: Space = u16::MAX;
/// The space of the files that are no pieces: one that is being written, was not finished, or whose removal
/// was not. After an
/// open the store gives each key of this space to [`Log::remove_piece`].
pub const LOOSE: Space = u16::MAX - 1;

/// The end of a log in which nothing is yet.
const EMPTY: Position = Position { segment: 1, offset: chain::HEADER };

/// Where a fact is now, by the index: `|space, key| index.fact(space, key)`.
/// A place of length 0 says that there was such a fact and that its record is lost: it reads as damaged, and can be
/// written anew or deleted.
pub type Current<'a> = &'a dyn Fn(Space, &[u8]) -> Result<Option<At>>;

/// How a log is laid out. Only new segments follow a change.
#[derive(Clone, Copy, Debug)]
pub struct Settings {
    /// The size of a segment of statements.
    pub statements: u32,
    /// The size of a segment of own facts. They are tidied often, so it is smaller.
    pub facts: u32,
    /// What a new log's checksums are salted with; `None` draws it. For tests that must repeat.
    pub salt: Option<u64>,
    /// Go on without a log that is lost. False, as it is if nobody says anything: an open refuses with
    /// [`Error::Lost`], which names the log, where one of the two logs is lost whole (no file is left of it, or
    /// nothing in its files can be read) and the index or anything else that is left says that it was there.
    ///
    /// True: the lost log is begun anew, and the walk tells what is lost. That is the caller's to say, for
    ///
    /// - with the statements (`log-...`) every erasure is forgotten: a statement of an erased row that somebody
    ///   sends again is taken as a new one. And numbers begin at 1 again;
    /// - with the facts (`own-...`) whatever was kept there reads as if it never was, and no piece is known.
    ///
    /// **The files of the lost log are set aside and not removed.** They stay in the folder under their names, and no
    /// number is used twice. Nothing reads them, writes to them or makes an index from them. Every open names them
    /// ([`Log::aside`]), until somebody has judged them and calls [`Log::remove_aside`]. **Every open tells that the log was
    /// begun anew** ([`Harm::BegunAnew`]) until then, also if no file was left of the lost one. Two things follow, and
    /// whoever says this has to know them:
    ///
    /// - **Files set aside may hold text that no erasure reaches**, also of what is erased later.
    /// - **The new log knows of no earlier erasure**, so an erased statement that comes in again is taken as new.
    ///
    /// The files of large pieces stay too when the facts are lost, for they may be the only copy and nothing says which
    /// are needed: [`Log::unrecorded_pieces`] has them, and [`Log::remove_piece`] removes one.
    ///
    /// With both logs and the index gone, and nothing else left, this is a new store, whatever is said here.
    pub begin_lost_anew: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings { statements: 64 << 20, facts: 4 << 20, salt: None, begin_lost_anew: false }
    }
}

/// Which of the two logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Which {
    /// The signed statements.
    Statements,
    /// This device's own facts.
    Facts,
}

/// A file of a log that was lost: see [`Settings::begin_lost_anew`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Aside {
    /// Which log it was of.
    pub log: Which,
    /// Its name in the store's folder, the one it always had.
    pub file: String,
    /// How long it is.
    pub bytes: u64,
}

/// Something in the log that does not match its checksum, or is gone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Damage {
    /// What it is.
    pub kind: Harm,
    /// The file.
    pub file: String,
    /// Its first byte.
    pub at: u64,
    /// How many bytes. 0: that is not known, or it is a whole file.
    pub len: u64,
    /// The statement, if its head still says so.
    pub statement: Option<Id>,
    /// The space and the key of the fact, if a head still says so.
    pub fact: Option<(Space, Vec<u8>)>,
    /// What stands sound before and behind it, as far as the walk that found it has read.
    pub between: Between,
}

/// What a [`Damage`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Harm {
    /// A statement or a fact whose head can be read and whose text or value cannot. It is known what it is of.
    Record,
    /// Bytes in which no record can be read, between others that can. Nobody can say what was there, nor how many.
    Hole,
    /// The end of a segment is cut off.
    End,
    /// A whole segment is gone.
    Segment,
    /// Both copies of a segment's header. Its records can still be read.
    Header,
    /// A note beside the segments, which was written again.
    Note,
    /// The log was lost whole and is begun anew: see [`Settings::begin_lost_anew`]. Every open says so until
    /// [`Log::remove_aside`] is called for that log.
    BegunAnew,
    /// The last word on a fact is gone. This record of it was overwritten because something newer came for its key, a value
    /// or a deletion, and nothing newer is in the log. It says so also where nothing else does: without an index, and
    /// if the end of the log is lost. Of a key in [`LOOSE`] it may be that a large piece was finished, or that it was removed.
    /// It is not said any more once [`Log::tidy_facts`] has given up the segment that this record is in.
    ///
    /// To find it a walk holds each key that was overwritten until something newer comes for it, so its memory is bounded by
    /// the facts that wait for something newer at one moment. Measured, all that a walk of the whole log takes at most, for
    /// 1,000,000 facts with keys of 32 bytes: none written anew 1 MB, one in 100 3 MB, one in 10 17 MB, all of them 380 MB. For
    /// 17,000 facts, as on a phone, all of them written anew: 8 MB.
    LastWord,
    /// A sound record of a kind that this program does not know. It is not harmed, but what it says is not heeded.
    Unknown,
    /// What an open is about to cut off behind the last whole commit: [`Opening::cut`]. After a power cut that is no loss. It is told to
    /// `say` of [`Log::open_saying`] alone, so that whoever has to remember it can write it down before it is gone.
    Cut,
}

/// The sound records nearest to a damage. In the log of statements these are statements. `None`: there is none, or the
/// walk did not read it: one that begins where a kept index ends says nothing of what is before that.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Between {
    /// The last one before it.
    pub before: Option<Neighbour>,
    /// The first one behind it.
    pub after: Option<Neighbour>,
}

/// See [`Between`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Neighbour {
    /// The number of that statement. In the log of facts, which has no numbers and no times, it is the number that the
    /// next statement was to get when that commit of facts was written. So a fact that is lost was written between two
    /// statements, by the numbers they had then. **A tidying writes facts anew**, so of those it says when they were
    /// last written, and not when first.
    pub number: Number,
    /// When that statement was first held. `first_held` is the caller's number, not a time the store vouches for.
    /// `None` for facts.
    pub first_held: Option<u64>,
}

impl Damage {
    fn of(kind: Harm, file: String, at: u64, len: u64) -> Self {
        Damage { kind, file, at, len, statement: None, fact: None, between: Between::default() }
    }

    /// Of which log something may be lost by this that it does not name. `None`: it names what it is about, or nothing is
    /// lost by it.
    ///
    /// **So a caller can tell a list of lost facts that is complete from one that is not**: if no damage of a walk
    /// from the beginning gives `Which::Facts` here, each lost fact is in the [`Damage::fact`] of one of them, and one that is
    /// neither found nor named was never there or was deleted. If one does, nobody knows which are lost. The same
    /// holds for the statements and [`Damage::statement`].
    pub fn may_hide(&self) -> Option<Which> {
        if self.statement.is_some() || self.fact.is_some() || self.file == tidy::NOTE || self.kind == Harm::Cut {
            return None;
        }
        let of_facts = self.file.starts_with("own-")
            || self.file == "newest-own"
            // one file for both: the places of the facts are the second half
            || self.file == chain::SURE && self.at > 0;
        Some(if of_facts { Which::Facts } else { Which::Statements })
    }
}

/// What opening a log found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Opening {
    /// Whether the positions the index covers are places in this log. If not, the index is not of this
    /// log, or the log has lost its end: reset the index and walk from the beginning.
    pub index_fits: bool,
    /// It does not, for it is an older one of this very log: a segment that it covers a place in was tidied since. So a
    /// backup or a copied folder leaves it.
    pub index_is_older: bool,
    /// Bytes cut off after the last whole commit, of which nothing says that they were confirmed: what a power cut
    /// leaves. Anything else that is damaged there stays, and the walk tells of it.
    pub cut: u64,
    /// There was no room to finish the open, and it took some from the reserve. [`Log::reserve`] says how much is left.
    pub used_reserve: bool,
}

/// One statement as the log has it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    /// Its number in order of arrival.
    pub number: Number,
    /// The statement's id.
    pub statement: Id,
    /// The row it is a voice of.
    pub row: Id,
    /// When it was first held.
    pub first_held: u64,
    /// Its bytes, or `None` if it is erased.
    pub bytes: Option<Vec<u8>>,
}

/// A change to one of this device's own facts.
#[derive(Clone, Copy, Debug)]
pub struct Change<'a> {
    /// Its space.
    pub space: Space,
    /// Its key, at most 4096 bytes.
    pub key: &'a [u8],
    /// Its new value; `None` deletes it.
    pub value: Option<&'a [u8]>,
}

/// The log. One at a time writes; the store holds the lock.
pub struct Log<F: Files> {
    files: Arc<F>,
    statements: Chain<F>,
    own: Chain<F>,
    reader: Reader<F>,
    /// The segment that is being tidied. An erasure has to reach its new file too.
    tidying: Option<Arc<tidy::Copy<F>>>,
    stopped: bool,
    /// How many bytes are left of the file `reserve`.
    reserve: u64,
    /// Which one it is, for the writers of pieces: they may outlive it.
    instance: Arc<Mark>,
    /// The files of the pieces that are being written.
    writers: Vec<(Id, Weak<pieces::OpenFile<F>>)>,
    /// Damage the open met beside the log itself; every walk tells of it.
    found: Vec<Damage>,
    aside: Vec<Aside>,
}

/// Bits nobody outside this process knows. On `wasm32-unknown-unknown` the standard library has none to
/// give, and they can be guessed there.
fn draw_salt() -> u64 {
    std::collections::hash_map::RandomState::new().build_hasher().finish().max(1)
}

/// Whether nothing says that this store was ever used, by what there is of its statements and by its notes. Else, if the facts
/// and what says where they begin are lost, their first segment is looked for under 65,536 names: an open does that, and so does
/// [`salts`]. A new store must not pay for it: there it took 0.2 s on a disk.
///
/// Both logs are begun before anything is written to either, the statements' first, and that one has a commit before the
/// first of the facts. So with its header alone and no note, nothing was ever in either.
fn is_unused<F: Files>(files: &F, statements: &Place) -> Result<bool> {
    let mut used = statements.is_sure() || statements.has_some();
    // the note of the statements' newest segment says it too, where that log is gone
    used = used || !statements.is_there && chain::is_said(files, statements.newest);
    let notes = [chain::first_note(Kind::Own), chain::first_note(Kind::Statements), tidy::NOTE];
    for note in notes.iter().chain(crate::store::NOTES.as_flattened()) {
        used = used || files.open(note, false)?.map_or(Ok(0), |f| f.size())? > 0;
    }
    // With all of those lost the folder still shows later segments. The first of each log says nothing: a first open that was
    // cut short leaves it. Only the store's own folder is listed, which a phone allows
    // too. A host that cannot list its files does without this.
    let later = |name: &String| {
        let number = name.strip_prefix("log-").or(name.strip_prefix("own-"));
        number.and_then(|n| n.get(..8)?.parse::<u32>().ok()).is_some_and(|n| n > 1)
    };
    Ok(!used && !files.names("")?.is_some_and(|names| names.iter().any(later)))
}

/// What [`Log::salts`] will say, before the log is opened, as far as its files say it. It writes nothing but what
/// that open does first: segments that were given up and are back are removed. `None`: no header of
/// that log is sound, or there is none.
///
/// Both files of a segment that is being tidied have the same number. It is that of an earlier log only if this one was
/// begun anew, and the notes of where it begins and how far it goes are both lost.
pub fn salts<F: Files>(files: &F) -> Result<(Option<u64>, Option<u64>)> {
    let a = Place::find(files, Kind::Statements, 0, None, false)?;
    let b = Place::find(files, Kind::Own, 0, None, is_unused(files, &a)?)?;
    Ok((a.salt, b.salt.map(|s| s.rotate_right(32))))
}

impl<F: Files> Log<F> {
    /// Open the log, or begin one. `covers` is what the index covers: statements, own facts.
    ///
    /// What was never confirmed is cut off, and what the last commit asked for is finished. Then
    /// [`Log::walk`] from `covers` brings the index up to date.
    ///
    /// This one knows no rule. That is asked in one case only: see [`Log::open_saying`].
    pub fn open(files: Arc<F>, settings: Settings, covers: (Position, Position)) -> Result<(Self, Opening)> {
        Log::open_saying(files, settings, covers, &NoRule, &mut |_| Ok(()))
    }

    /// The same, and before this writes over or cuts off anything that says that something was lost, `say` is told of it: notes that
    /// say nothing any more and are written again, a log that is begun anew, an end or a segment that only the index knows of, and
    /// what was never confirmed and is cut off ([`Harm::Cut`], which is no loss). Only if there is something to tell, and up to four times in one open.
    /// After that nobody may find it again: if the power goes, the next open sees nothing wrong.
    /// So whoever has to remember it writes it down there. If `say` gives an error so does this, and then
    /// nothing of what it was told was written over. An open that was killed after that, and before it mended, leaves the same to the
    /// next one, which tells it again: the kind, the file and the place are the same then.
    ///
    /// [`Log::walk`] tells of the losses once more, and of what this leaves as it is.
    ///
    /// The last commit may be an erasure that was not done, whose list of what it overwrites cannot be read. Then `rule` says what is kept of
    /// those texts, as it did for that list.
    pub fn open_saying(
        files: Arc<F>,
        settings: Settings,
        covers: (Position, Position),
        rule: &dyn Rule,
        say: &mut dyn FnMut(&[Damage]) -> Result<()>,
    ) -> Result<(Self, Opening)> {
        let reserved = reserve::length(&*files)?;
        refuse_newer(&*files)?;
        let salt = settings.salt.unwrap_or_else(draw_salt);
        let newest = chain::read_newest(&*files, Kind::Statements)?.0.unwrap_or(0);
        let mut last = tidy::read_last(&*files, covers.0.segment.max(newest))?;
        // All that says whether something is lost is asked before anything is written.
        let mut a = Place::find(&*files, Kind::Statements, covers.0.segment, last.copy, false)?;
        let new = is_unused(&*files, &a)?;
        let mut b = Place::find(&*files, Kind::Own, covers.1.segment, None, new)?;
        let new = new && !b.is_sure();
        a.used = a.has_some() || b.has_some();
        b.used = a.used;
        let (salt_a, salt_b) = (a.salt, b.salt);
        a.salt_from(&*files, salt_b, last.copy)?;
        b.salt_from(&*files, salt_a, None)?;
        let new = new && covers.0.max(covers.1) <= EMPTY && !chain::is_said(&*files, b.newest);
        // where syncs are not kept, the two files of the first open may arrive in any order
        let any_order = !b.has_some() && files.durability() == Durability::BestEffort;
        let new_a = new && !a.is_there && (!b.is_there || any_order) && !chain::is_said(&*files, a.newest);
        let (other, new_b) = (b.is_there, new && !b.is_there);
        for (new, log, place, seen) in
            [(new_a, Which::Statements, &mut a, covers.0), (new_b, Which::Facts, &mut b, covers.1)]
        {
            if place.salt.is_some() {
                // told at every open, until somebody says that it is judged
                last.damage.extend(place.anew.then(|| place.lost()));
                continue;
            }
            // the index has seen it, also if no file and no note is left: what is begun now is no part of that
            place.last = place.last.max(seen.segment);
            let lost = place.lost();
            if !new && !settings.begin_lost_anew {
                return Err(Error::Lost { log });
            }
            place.begin_behind(new);
            if !new || other {
                last.damage.push(lost);
            }
        }
        last.only_from(a.first);
        let lost: Vec<_> =
            last.damage.iter().cloned().chain(a.lost_notes(covers.0)).chain(b.lost_notes(covers.1)).collect();
        if !lost.is_empty() {
            say(&lost)?;
        }
        // the first open of all was cut short between the two: the second is begun with the number of the first
        let known = a.salt.or(b.salt.map(|s| s.rotate_right(32)));
        let salt = known.filter(|_| new).unwrap_or(salt);
        let (statements, a) = Chain::open(files.clone(), &a, settings.statements, salt, covers.0, last.copy, say)?;
        let (own, b) = Chain::open(files.clone(), &b, settings.facts, salt.rotate_left(32), covers.1, None, say)?;
        last.damage.extend(a.lost.into_iter().chain(b.lost));
        last.only_from(statements.first);
        let aside: Vec<_> = a.aside.into_iter().chain(b.aside).collect();
        let reader = Reader {
            files: files.clone(),
            statements: statements.shared.clone(),
            own: own.shared.clone(),
            pieces: Arc::new(Turns::new(None)),
        };
        let mut log = Log {
            files,
            statements,
            own,
            reader,
            tidying: None,
            stopped: false,
            reserve: 0,
            instance: Arc::default(),
            writers: vec![],
            found: vec![],
            aside,
        };
        let (fits, again) = log.settle(&mut last, &a.last, rule, say)?;
        for done in [&a.last, &b.last] {
            log.finish(done, rule, &mut |lost| {
                say(lost)?;
                last.damage.extend_from_slice(lost);
                Ok(())
            })?;
        }
        // from here on that commit is not the last one any more
        for (segment, generation) in again {
            log.finish_again(segment, generation)?;
        }
        if a.cut_erasure {
            log.say_erased_again()?;
        }
        if let (true, Some((segment, generation))) = (a.cut_tidying, last.copy) {
            log.say_tidied_again(segment, generation)?;
        }
        // now that it is said once more
        a.rest.map_or(Ok(()), |rest| log.statements.cut_rest(rest))?;
        log.statements.has_rest = false;
        log.found = last.damage;
        let used_reserve = log.look_at_reserve() < reserved;
        let index_is_older = log.statements.is_inside_a_tidied(covers.0)?;
        Ok((
            log,
            Opening {
                index_fits: fits && a.covers_ok && b.covers_ok,
                index_is_older,
                cut: a.cut + b.cut,
                used_reserve,
            },
        ))
    }

    /// The record of an erasure that was the last commit is damaged and cut off. If its statements are
    /// overwritten it was confirmed: write it once more.
    fn say_erased_again(&mut self) -> Result<()> {
        let body = record::encode_targets(&[]);
        // all in one commit: it is written over the damaged one, and after a part of them nobody would look for the others
        let voices = self.unsaid(self.statements.end(), true)?.take().into_iter();
        let new: Vec<_> = voices
            .map(|(number, row)| New { what: What::EraseVoice { number, row }, body: &body, reserve: 0 })
            .collect();
        if !new.is_empty() {
            let files = self.files.clone();
            reserve::with_room(&*files, &mut || self.statements.append(&new).map(drop))?;
        }
        Ok(())
    }

    /// What this erasure overwrites, where its own list of that cannot be read: every statement of its row that stands before it. And whatever has no sound
    /// head, for that may be one of them, and nobody can read it; `true`: it was written over before, and the sync behind that may have failed. This reads the log up to there,
    /// and a file of another log is one hole ([`Chain::fill`] leaves it alone).
    #[allow(clippy::type_complexity)]
    fn targets_of(&self, by: &Head, rule: &dyn Rule) -> Result<(Vec<Target>, Vec<(u32, u32, u32, bool)>)> {
        let (mut targets, mut holes) = (vec![], vec![]);
        for n in self.statements.first..=by.at.segment {
            let s = match self.statements.segment(n) {
                Err(Error::Damaged { .. }) => continue,
                s => s?,
            };
            let mut scan = self.statements.scan(&s, chain::HEADER)?;
            while let Some(item) = scan.next()? {
                match item {
                    Item::Record(h, _) if n == by.at.segment && h.at.offset >= by.at.offset => break,
                    Item::Record(h, body) if by.what.erases(&h.what) => {
                        let kept = body.kept(h.area(), rule);
                        targets.push(Target { at: h.at, kept: kept.unwrap_or_else(|| record::NOT_KNOWN.to_vec()) });
                    }
                    Item::Garbage { from, to, hole: hole @ (Hole::Text | Hole::Blank) }
                        if n < by.at.segment || to <= by.at.offset =>
                    {
                        holes.push((n, from, to, hole == Hole::Blank));
                    }
                    _ => {}
                }
            }
        }
        Ok((targets, holes))
    }

    /// Do once more what the last commit asked for beside itself. `say` is told of what this writes over without knowing what it was, before it does.
    fn finish(
        &self,
        last: &[(Head, Body)],
        rule: &dyn Rule,
        say: &mut dyn FnMut(&[Damage]) -> Result<()>,
    ) -> Result<()> {
        let mut facts = vec![];
        for (h, body) in last {
            match (&h.what, body) {
                (by @ (What::Erase { .. } | What::EraseVoice { .. }), body) => {
                    let (targets, holes) = match body {
                        Body::Whole(b) => {
                            (record::decode_targets(b).ok_or_else(|| self.statements.damaged(h.at))?, vec![])
                        }
                        _ => self.targets_of(h, rule)?,
                    };
                    self.wipe_statements(by, &targets)?;
                    for holes in holes.chunk_by(|a, b| a.0 == b.0) {
                        let s = self.statements.segment(holes[0].0)?;
                        let of = |&(_, from, to, _): &(u32, u32, u32, bool)| {
                            Damage::of(Harm::Hole, s.name.clone(), from.into(), (to - from).into())
                        };
                        let new: Vec<_> = holes.iter().filter(|h| !h.3).map(of).collect();
                        if !new.is_empty() {
                            say(&new)?;
                        }
                        let places: Vec<_> = holes.iter().map(|&(_, from, to, _)| (from, to)).collect();
                        self.statements.fill(&s, &places, &[])?;
                    }
                }
                (What::Put { space, key, old: Some(old) } | What::Delete { space, key, old: Some(old) }, _) => {
                    facts.push((*space, key, *old));
                }
                (What::TidyDone { segment, generation }, _) => self.settle_copy(*segment, *generation, true)?,
                _ => {}
            }
        }
        // together, for each of these calls is a sync
        self.wipe_facts(&facts)
    }

    /// The files of a log that was lost and begun anew ([`Settings::begin_lost_anew`]), until somebody removes them.
    pub fn aside(&self) -> &[Aside] {
        &self.aside
    }

    /// Whether this log was begun anew behind one that was lost, and [`Log::remove_aside`] was not called for it since.
    pub fn is_begun_anew(&self, log: Which) -> bool {
        match log {
            Which::Statements => self.statements.is_anew(),
            Which::Facts => self.own.is_anew(),
        }
    }

    /// The loss of this log is judged: remove the files that are set aside, if there are any, and tell no more that it was
    /// begun anew. They are in no file when this
    /// returns. Nothing else removes them. After an error or a power cut some may be left: call it again.
    pub fn remove_aside(&mut self, log: Which) -> Result<()> {
        self.ready()?;
        if self.is_begun_anew(log) {
            match log {
                Which::Statements => self.statements.remove_aside(&self.aside)?,
                Which::Facts => self.own.remove_aside(&self.aside)?,
            }
            self.aside.retain(|a| a.log != log);
        }
        Ok(())
    }

    /// What the index covers once it has everything returned so far.
    pub fn covers(&self) -> (Position, Position) {
        (self.statements.end(), self.own.end())
    }

    /// Make the note safe that says how far each log is confirmed: see "Up to where it is confirmed". For a store that is
    /// closed: after this, damage up to the end of a log is told of whatever else is lost. Nothing is lost without it.
    pub fn note_the_end(&mut self) -> Result<()> {
        self.ready()?;
        self.fill_reserve();
        if self.statements.is_noted() && self.own.is_noted() {
            return Ok(());
        }
        self.statements.have_a_place();
        self.own.have_a_place();
        let (mut a, mut b) = (true, true);
        for last in [false, true] {
            a &= self.statements.vouch_everywhere(last)?;
            b &= self.own.vouch_everywhere(last)?;
            // they are in one file
            self.statements.vouch_is_safe()?;
        }
        self.statements.is_everywhere(a);
        self.own.is_everywhere(b);
        Ok(())
    }

    /// How many commits in a row could not write their word of how far the log is confirmed, as on a full disk. They are
    /// safe all the same, but until a word is written, or an index is flushed, damage to them may be cut off in silence.
    pub fn words_missed(&self) -> u32 {
        self.statements.missed.max(self.own.missed)
    }

    /// The number each log was given when it was begun, never 0 where it was drawn: the statements' and the facts'.
    /// The two are the same until one of the logs is lost and begun anew: that one has another number then, and the other
    /// keeps its own. So an index of which neither number is known belongs to another store, or both logs were lost
    /// since; [`Log::open_saying`] tells of [`Harm::BegunAnew`] at the open where that is found, and at no later one.
    pub fn salts(&self) -> (u64, u64) {
        (self.statements.salt, self.own.salt.rotate_right(32))
    }

    /// The number the next statement gets.
    pub fn next_number(&self) -> Number {
        self.statements.next
    }

    /// Whether an earlier error stopped it. It still answers reads, but not for what the step that failed
    /// was to erase, replace or move.
    pub fn is_stopped(&self) -> bool {
        self.stopped
    }

    fn commit(&self) -> Commit {
        let (covers, covers_facts) = self.covers();
        Commit { covers, covers_facts, ..Commit::default() }
    }

    fn ready(&self) -> Result<()> {
        if self.stopped {
            return Err(Error::Stopped);
        }
        Ok(())
    }

    /// An error after writing began stops the log: what the disk holds is not known. But not where there was no room for a
    /// commit and all of it was taken back: then the log is as it was before, and takes the next change once there is room.
    ///
    /// That is asked right after the commit, and once: whoever gives an error on to another `or_stop` stops the log there.
    /// So does all that fails behind a commit.
    fn or_stop<T>(&mut self, r: Result<T>) -> Result<T> {
        let undone = std::mem::take(&mut self.statements.intact) | std::mem::take(&mut self.own.intact);
        self.stopped |= r.is_err() && !(undone && matches!(r, Err(Error::Full)));
        r
    }

    /// Keep statements, all of them or none. They are safe when this returns.
    pub fn put(&mut self, puts: &[Put], rule: &dyn Rule) -> Result<Commit> {
        self.ready()?;
        if puts.is_empty() {
            return Ok(self.commit());
        }
        let readings: Vec<_> = puts.iter().map(|p| rule.read(p.bytes)).collect();
        let new: Vec<_> = puts
            .iter()
            .zip(&readings)
            .zip(self.statements.next..)
            .map(|((p, r), number)| New {
                what: What::Statement { number, first_held: p.first_held, statement: p.statement, row: p.row },
                body: p.bytes,
                reserve: record::encode_reading(r).len(),
            })
            .collect();
        let first = self.statements.next;
        chain::commit_len(&new)?;
        let at = self.append(Which::Statements, &new, Use::Adds);
        let at = self.or_stop(at)?;
        let entries = puts.iter().zip(readings).zip(at).zip(first..);
        let entries = entries.map(|(((p, reading), at), number)| Entry {
            number,
            statement: p.statement,
            row: p.row,
            first_held: p.first_held,
            at,
            reading,
        });
        Ok(Commit { entries: entries.collect(), ..self.commit() })
    }

    /// Erase a row: overwrite every statement of it. `places` are those of **all** its voices, as the
    /// index has them. When this returns their text is in no file, whatever happens then. The store
    /// may keep why it was erased as a fact of its own.
    ///
    /// A place may be the one from before its segment was tidied, if the record's head was damaged later. Then
    /// what is left of the row is looked for in that segment, and what there has no sound head goes with it:
    /// nobody can read it, and it may be this row's.
    pub fn erase(&mut self, row: &Id, places: &[At], rule: &dyn Rule) -> Result<Commit> {
        self.overwrite_all(What::Erase { row: *row }, places, rule)?;
        Ok(Commit { erased: vec![*row], ..self.commit() })
    }

    /// Erase one voice of a row: overwrite the statement with this number, which is at this place, and leave the
    /// others of its row as they are. The promise is that of [`Log::erase`]. A statement that is there twice has two
    /// numbers, and each is erased by itself.
    pub fn erase_voice(&mut self, row: &Id, number: Number, at: At, rule: &dyn Rule) -> Result<Commit> {
        self.overwrite_all(What::EraseVoice { number, row: *row }, &[at], rule)?;
        Ok(Commit { erased_voices: vec![number], ..self.commit() })
    }

    fn overwrite_all(&mut self, by: What, places: &[At], rule: &dyn Rule) -> Result<()> {
        self.ready()?;
        let (mut targets, mut seen) = (vec![], HashSet::new());
        let mut places: Vec<_> = places.iter().map(|at| (*at, false)).collect();
        while let Some((at, strayed)) = places.pop() {
            if seen.contains(&at) {
                continue;
            }
            let found = self.statements.look(at, &|w| by.erases(w))?;
            if !strayed && matches!(found, Found::Unsound | Found::Other) {
                // The segment may have been tidied since: then nothing says that this is still the place, also if there
                // is damage where it was.
                match (self.strayed(at.segment, &by)?, found) {
                    (Some(found), _) => {
                        places.extend(found.into_iter().map(|at| (at, true)));
                        continue;
                    }
                    (None, Found::Unsound) => {}
                    _ => return Err(Error::Invalid("an erasure of a place where the row is not")),
                }
                seen.insert(at);
                targets.push(Target { at, kept: vec![] });
                continue;
            }
            let kept = match found {
                Found::It(h) => match self.statements.read(at) {
                    Ok((_, Body::Whole(b))) => record::encode_reading_in(&rule.read(&b), h.area()),
                    Ok((h, Body::Erased(Some(_)))) if !self.statements.is_left(&h)? => continue,
                    // once more: a cut may have left its mark and not all of the zeros
                    Ok((_, Body::Erased(kept))) => kept.unwrap_or_default(),
                    Ok((_, Body::Damaged)) | Err(Error::Damaged { .. }) => vec![],
                    Err(e) => return Err(e),
                },
                Found::Unsound | Found::Blank => vec![],
                Found::Gone | Found::Other => continue,
            };
            seen.insert(at);
            targets.push(Target { at, kept });
        }
        let body = record::encode_targets(&targets);
        let new = [New { what: by, body: &body, reserve: 0 }];
        chain::commit_len(&new)?;
        let done = self.append(Which::Statements, &new, Use::Erases);
        let done = done.and_then(|_| self.wipe_statements(&new[0].what, &targets));
        self.or_stop(done)
    }

    fn wipe_statements(&self, by: &What, targets: &[Target]) -> Result<()> {
        // nothing is copied from here to the end, so what is in the copy by then is overwritten there too,
        // and what is not is copied as it is after
        let copied = self.tidying.as_ref().map(|c| c.hold());
        self.statements.wipe(targets.iter().map(|t| (t.at, &t.kept[..])), &|_, w| by.erases(w))?;
        copied.map_or(Ok(()), |c| c.wipe(&self.statements, targets))
    }

    /// Change this device's own facts, all of them or none. They are safe when this returns, and values
    /// that were replaced or deleted are in no file. If a key is there twice, the last one counts.
    ///
    /// All of it is one commit of at most 1 GiB: each value, its key and about 60 bytes. It is put together in memory
    /// before it is written, so as much again is needed there.
    pub fn change(&mut self, changes: &[Change], current: Current) -> Result<Commit> {
        self.ready()?;
        if changes.iter().any(|c| c.space >= LOOSE) {
            return Err(Error::Invalid("a space the log keeps for itself"));
        }
        let erases = changes.iter().all(|c| c.value.is_none());
        self.change_any(changes, current, if erases { Use::Erases } else { Use::Adds })
    }

    fn change_any(&mut self, changes: &[Change], current: Current, this: Use) -> Result<Commit> {
        if changes.is_empty() {
            return Ok(self.commit());
        }
        // where a key is for the last time
        let last: HashMap<_, _> = changes.iter().enumerate().map(|(i, c)| ((c.space, c.key), i)).collect();
        let (mut new, mut old) = (vec![], vec![]);
        for (i, c) in changes.iter().enumerate() {
            if c.key.len() > record::MAX_KEY {
                return Err(Error::Invalid("a key of more than 4096 bytes"));
            }
            if last.get(&(c.space, c.key)) != Some(&i) {
                continue;
            }
            // a place of no length: the fact is known, and its record is lost
            let was = current(c.space, c.key)?.filter(|at| at.len > 0);
            if let Some(at) = was {
                if matches!(self.own.look(at, &|w| is_fact(w, c.space, c.key))?, Found::Other) {
                    return Err(Error::Invalid("a fact that is not where the index says"));
                }
                old.push((c.space, c.key, at));
            }
            let (space, key) = (c.space, c.key.to_vec());
            new.push(match c.value {
                Some(v) => New { what: What::Put { space, key, old: was }, body: v, reserve: 0 },
                None => New { what: What::Delete { space, key, old: was }, body: &[], reserve: 0 },
            });
        }
        chain::commit_len(&new)?;
        // so that a log of facts that is lost is known to be lost: see `Log::open`
        let first = match self.statements.end() {
            EMPTY => self.append(Which::Statements, &[], this),
            _ => Ok(vec![]),
        };
        let at = first.and_then(|_| self.append(Which::Facts, &new, this));
        let at = at.and_then(|at| self.wipe_facts(&old).map(|()| at));
        let at = self.or_stop(at)?;
        let facts = new.into_iter().zip(at).filter_map(|(n, at)| match n.what {
            What::Put { space, key, .. } => Some(Fact::Put(space, key, at)),
            What::Delete { space, key, .. } => Some(Fact::Deleted(space, key)),
            _ => None,
        });
        Ok(Commit { facts: facts.collect(), ..self.commit() })
    }

    fn wipe_facts<K: AsRef<[u8]>>(&self, old: &[(Space, K, At)]) -> Result<()> {
        let is = |i: usize, w: &What| old.get(i).is_some_and(|(s, k, _)| is_fact(w, *s, k.as_ref()));
        self.own.wipe(old.iter().map(|(_, _, at)| (*at, &[][..])), &is)
    }
}

fn is_fact(w: &What, space: Space, key: &[u8]) -> bool {
    matches!(w, What::Put { space: s, key: k, .. } if *s == space && k == key)
}
