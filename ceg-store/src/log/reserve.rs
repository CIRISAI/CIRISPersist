//! Room for erasing on a full disk.
//!
//! An erasure adds a record to the log. So on a disk without a free byte nobody could erase. The file `reserve` holds 64 KB for
//! that: where the record of an erasure does not fit, the file is cut shorter by 8 KB and the record is tried once more, until it
//! fits or there is nothing left of the reserve. No other change touches it. It is filled again at an open and in
//! [`Log::note_the_end`], and if there is no room for that it is no error.
//!
//! **What is in it says nothing**, and so does its length: nothing is read from it, and any state of it that a power cut leaves
//! is right. Its bytes are not zeros and not alike, for some file systems keep no blocks for such.
//!
//! What it does not do:
//! - It does not hold the room between the cut and the record, if somebody else takes it just then: another program, or a piece that is written.
//! - The room that was cut off can be used by any change after it.
//! - **It does not make room, and neither does erasing**, which writes over old bytes and adds a record. Room comes back from
//!   [`Log::remove_piece`], from [`Log::tidy_facts`] where whole segments are needed no more, and from [`Log::tidy`], which writes what is
//!   needed of a segment anew first and is refused on a full disk. So on a disk that stays full some 300 erasures are possible.
use super::{chain, Log, Which};
use crate::{
    files::{File, Files},
    Error, Result,
};

pub(super) const RESERVE: &str = "reserve";
const WHOLE: u64 = 64 << 10;
const STEP: u64 = 8 << 10;

impl<F: Files> Log<F> {
    /// How many bytes are kept for erasing on a full disk, at most 65,536. An erasure takes some 200 of them, and a deletion of
    /// a fact too. Less than the most says that the disk was full; 0 that the next erasure may be refused.
    pub fn reserve(&self) -> u64 {
        self.reserve
    }

    /// See how much is there, and fill it.
    pub(super) fn look_at_reserve(&mut self) {
        let there = self.files.open(RESERVE, false).and_then(|f| f.map_or(Ok(0), |f| f.size()));
        self.reserve = there.map_or(0, |n| n.min(WHOLE));
        self.fill_reserve();
    }

    /// Fill it, if it is not whole and there is room. What went wrong with that is nobody's error.
    pub(super) fn fill_reserve(&mut self) {
        let had = self.reserve;
        if had >= WHOLE {
            return;
        }
        let Ok(file) = chain::make(&*self.files, RESERVE) else { return };
        let mut n = self.statements.salt | 1;
        let bytes: Vec<u8> = (had..WHOLE)
            .map(|_| {
                n ^= n << 13;
                n ^= n >> 7;
                n ^= n << 17;
                n as u8
            })
            .collect();
        match file.write_at(&bytes, had).and_then(|()| file.sync()) {
            Ok(()) => self.reserve = WHOLE,
            // the last room is not for this
            Err(_) => _ = file.truncate(had).and_then(|()| file.sync()),
        }
    }

    /// Give up a part of it. False: there is nothing left.
    fn give_room(&mut self) -> bool {
        let less = self.reserve.saturating_sub(STEP);
        let cut = self.files.open(RESERVE, false).and_then(|f| match f {
            Some(f) if self.reserve > 0 => f.truncate(less).and_then(|()| f.sync()).map(|()| true),
            _ => Ok(false),
        });
        // if that went wrong nobody knows what is left
        self.reserve = if cut.is_ok() { less } else { 0 };
        cut.unwrap_or(false)
    }

    /// Add a commit to one of the logs. With `erases` the reserve is there for it.
    pub(super) fn append(&mut self, which: Which, new: &[chain::New], erases: bool) -> Result<Vec<crate::types::At>> {
        // one that is too large for all of it does not take a part; it may need a new segment too
        let enough = chain::commit_len(new)?.saturating_add(chain::HEADER.into()) <= self.reserve;
        loop {
            let chain = match which {
                Which::Statements => &mut self.statements,
                Which::Facts => {
                    // The end of a commit of facts says which number the next statement gets: see `Neighbour::number`.
                    self.own.next = self.statements.next;
                    &mut self.own
                }
            };
            let done = chain.append(new);
            let undone = chain.intact;
            if !(erases && enough && undone && matches!(done, Err(Error::Full)) && self.give_room()) {
                return done;
            }
        }
    }
}
