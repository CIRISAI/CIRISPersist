//! Room for erasing on a full disk.
//!
//! An erasure adds a record to the log. So on a disk without a free byte nobody could erase. The file `reserve` holds 64 KB for
//! that: where the record of an erasure does not fit, the file is cut shorter by 8 KB and the record is tried once more, until it
//! fits or there is nothing left of the reserve. Then the file takes back what the record did not need.
//!
//! **It belongs to erasures alone, also indirectly.** Whatever adds something, a statement, a fact or a piece, first makes the reserve
//! whole, and is refused with [`Error::Full`] if there is no room for that. So nothing new is taken out of room that an erasure freed: a full
//! disk takes nothing new until there is room, and erasing works. While it is whole that costs a look at a number in memory. It is
//! filled at an open, in [`Log::note_the_end`], and at the end of what gives room back: a tidying, and a piece that is removed. A
//! tidying neither needs it nor uses it, but for the note below.
//!
//! **The rule: it is spent only on what takes text away or gives room back in the same call, and on an open that could not be finished
//! without it.** The second is the note that says that whole segments of facts go: it is written with room from the reserve, and what goes gives
//! more back. The third is a segment or a note that a power cut left half begun: a store that does not open can erase nothing.
//!
//! **What is in it says nothing**, and so does its length: nothing is read from it, and any state of it that a power cut leaves
//! is right. Its bytes are not zeros and not alike, for some file systems keep no blocks for such.
//!
//! What it does not do:
//! - It does not hold the room between the cut and the record, if somebody else takes it just then: another program, or the index.
//!   Whoever writes a piece asks whether the reserve is whole; only a write that is on its way in another thread just then can take some.
//! - **It does not make room, and neither does erasing**, which writes over old bytes and adds a record. Room comes back from
//!   [`Log::remove_piece`], from [`Log::tidy_facts`] where whole segments are needed no more, and from [`Log::tidy`], which writes what is
//!   needed of a segment anew first and is refused on a full disk. So on a disk that stays full some 150 to 400 erasures are possible, by how many voices a row has.
use super::{chain, Log, Which};
use crate::{
    files::{File, Files},
    types::At,
    Error, Result,
};
use std::sync::atomic::{AtomicBool, Ordering};

pub(super) const RESERVE: &str = "reserve";
/// How long it is when it is whole.
pub const RESERVE_WHOLE: u64 = 64 << 10;
const STEP: u64 = 8 << 10;

impl<F: Files> Log<F> {
    /// How many bytes are kept for erasing on a full disk, at most 65,536. An erasure takes some 200 of them, and a deletion of
    /// a fact too. Less than the most says that the disk was full; 0 that the next erasure may be refused.
    pub fn reserve(&self) -> u64 {
        self.reserve
    }

    /// See how much is there, and fill it. How much it was.
    pub(super) fn look_at_reserve(&mut self) -> u64 {
        self.measure_reserve();
        let had = self.reserve;
        self.fill_reserve();
        had
    }

    fn measure_reserve(&mut self) {
        self.set_reserve(length(&*self.files).unwrap_or(0));
    }

    /// Fill it as far as there is room. False: it is not whole. What went wrong with that is nobody's error.
    pub(super) fn fill_reserve(&mut self) -> bool {
        let had = self.reserve;
        if had >= RESERVE_WHOLE {
            return true;
        }
        let mut n = self.statements.salt | 1;
        let bytes: Vec<u8> = (had..RESERVE_WHOLE)
            .map(|_| {
                n ^= n << 13;
                n ^= n >> 7;
                n ^= n << 17;
                n as u8
            })
            .collect();
        let Ok(file) = chain::make(&*self.files, RESERVE) else { return false };
        // where there is no room for all of it, what fits is there all the same
        let whole = file.write_at(&bytes, had).is_ok();
        let safe = file.sync().is_ok();
        drop(file);
        self.measure_reserve();
        if whole && !safe {
            // nobody knows how much of it takes room: it is written again the next time
            self.set_reserve(had);
        }
        self.reserve >= RESERVE_WHOLE
    }

    /// One more step of the store's own open, once the log is open: with room from the reserve if there is no other. It has back what
    /// the step did not need. For a step before that, as in `say`, there is [`with_room`].
    pub(crate) fn finish_open_with(&mut self, step: &mut dyn FnMut() -> Result<()>) -> Result<()> {
        let files = self.files.clone();
        let done = with_room(&*files, step);
        self.measure_reserve();
        self.fill_reserve();
        done
    }

    fn set_reserve(&mut self, n: u64) {
        self.reserve = n;
        self.instance.0.store(n < RESERVE_WHOLE, Ordering::Release);
    }

    /// Give up a part of it. False: there is nothing left.
    pub(super) fn give_room(&mut self) -> bool {
        let had = self.reserve;
        // before there is room for them, those who write pieces are told
        self.set_reserve(had.saturating_sub(STEP));
        let cut = self.files.open(RESERVE, false).and_then(|f| match f {
            Some(f) if had > 0 => f.truncate(self.reserve).and_then(|()| f.sync()).map(|()| true),
            _ => Ok(false),
        });
        if cut.is_err() {
            // nobody knows what is left
            self.set_reserve(0);
        }
        cut.unwrap_or(false)
    }

    /// Add a commit to one of the logs, and see that the reserve is for erasing alone.
    pub(super) fn append(&mut self, which: Which, new: &[chain::New], this: Use) -> Result<Vec<At>> {
        // one that is too large for all of it does not take a part; it may need a new segment too
        let enough = chain::commit_len(new)?.saturating_add(chain::HEADER.into()) <= self.reserve;
        if this == Use::Adds && !self.fill_reserve() {
            // nothing was written
            self.own.intact = true;
            return Err(Error::Full);
        }
        let mut cut = false;
        let done = loop {
            let chain = match which {
                Which::Statements => &mut self.statements,
                Which::Facts => {
                    // The end of a commit of facts says which number the next statement gets: see `Neighbour::number`.
                    self.own.next = self.statements.next;
                    &mut self.own
                }
            };
            let done = chain.append(new);
            let again = this == Use::Erases && enough && chain.intact && matches!(done, Err(Error::Full));
            if !(again && self.give_room()) {
                break done;
            }
            cut = true;
        };
        if cut {
            // what this did not need
            self.fill_reserve();
        }
        done
    }
}

/// How long it is, but no more than it should be.
pub(super) fn length<F: Files>(files: &F) -> Result<u64> {
    Ok(files.open(RESERVE, false)?.map_or(Ok(0), |f| f.size())?.min(RESERVE_WHOLE))
}

/// One step of an open that may need room: a power cut can leave a segment or a note half begun. On a full disk there is no room to
/// finish that but in the reserve. Only the step is done again and not the open: what that has found and mended before is told once.
pub(crate) fn with_room<F: Files>(files: &F, step: &mut dyn FnMut() -> Result<()>) -> Result<()> {
    loop {
        match step() {
            Err(Error::Full) => {}
            done => return done,
        }
        let had = length(files)?;
        match files.open(RESERVE, false)? {
            Some(f) if had > 0 => f.truncate(had.saturating_sub(STEP)).and_then(|()| f.sync())?,
            _ => return Err(Error::Full),
        }
    }
}

/// Which log this is, for those who write pieces; and whether its reserve is not whole, for they do not ask the log.
#[derive(Default)]
pub(super) struct Mark(AtomicBool);

impl Mark {
    pub fn is_short(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// What a commit is to the reserve.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Use {
    /// It adds something. The reserve is made whole first, or there is no room for this.
    Adds,
    /// It erases something, and may use the reserve.
    Erases,
    /// The log's own housekeeping: a tidying, which gives room back, and the name of a file that is gone. Neither.
    Neither,
}
