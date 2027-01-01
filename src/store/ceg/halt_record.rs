//! The record of an accord's halts, and **what a damaged one answers**.
//!
//! No statement says all that is in it: which halts latched here, how much of each fuse has run, what was counted. Without it a halt
//! can end that is in force (`design/ceg-store/step2/KEYS.md`, "The record of the halts"). So it is kept twice, in one
//! commit, and where neither copy can be read the answer is that a halt stands.
//!
//! An error of the disk may pass, so by itself it writes nothing down ([`How::NotRead`]).
//!
//! The copies lie side by side in the log. One wrong bit takes one of them; one bad sector can take both.
use std::collections::BTreeMap;

use ceg_store::log::Change;
use ceg_store::Error as StoreError;
use serde::{Deserialize, Serialize};

use super::fold::{decode, encode};
use super::keys::{hash, text};
use super::{spaces, CegStore};

/// **The name of the halt that stands because the record cannot be read.** It is the id of no row, so no row confirms, ends or
/// lapses it. The host ends it, with `clear_active_halt` and this name, when it knows that no halt stands of which only the
/// record told.
pub const UNREADABLE_HALTS: &str = "the-record-of-this-accords-halts-was-damaged";

/// The halt an accord is under and its latch, which stays when no halt stands, as SQLite's line in `accord_active_halt` has it. No statement says it: when it was latched
/// and how much of its fuse has run are this device's own.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct Halt {
    pub accord: String,
    pub halt: String,
    pub set_at: String,
    pub latch: Option<String>,
    /// Which of two copies is the newer one. None in a store from before the second copy.
    #[serde(default)]
    pub written: i64,
}

/// The record, and how it was found.
#[derive(Debug)]
pub(super) struct Found {
    pub halt: Halt,
    pub how: How,
}

#[derive(Debug)]
pub(super) enum How {
    /// A copy was read.
    Whole,
    /// No copy can be read, and that stays so: a checksum is wrong, or the disk's error was there at the open already. The halt is
    /// [`in_place_of_a_damaged_one`], and the next write puts it over the record.
    Damaged,
    /// **The disk gave an error for a copy, and no other can be read. It may pass.** The halt is the same for this one question, and nothing is
    /// written on the strength of it.
    NotRead(std::io::Error),
}

/// **What a record of which no copy can be read answers.** This function alone decides it: `Some`, that a halt stands. With `None`
/// here it would be "nothing was written down", and a halt can end by that.
fn in_place_of_a_damaged_one(accord: &str) -> Option<Halt> {
    Some(Halt {
        accord: accord.to_owned(),
        halt: UNREADABLE_HALTS.to_owned(),
        set_at: text(crate::host::clock::now()),
        latch: None,
        written: 0,
    })
}

/// The keys of the two copies.
pub(super) fn keys(accord: &str) -> [Vec<u8>; 2] {
    let first = hash(accord).to_vec();
    let second = [&first[..], &[2]].concat();
    [first, second]
}

/// The record of this accord. An error only where the store itself does not go on, never for what is damaged or cannot be read.
///
/// Both copies are read each time. So a damaged one is counted while the other is still whole ([`super::noted`]); and where an index
/// that was made again has found an older version of one, for the head of the newest could not be read, the newer copy answers.
pub(super) fn read(store: &CegStore, accord: &str) -> Result<Option<Found>, StoreError> {
    let (mut damaged, mut not_read, mut newest) = (false, None, None::<Halt>);
    for key in keys(accord) {
        let copy = store.fact(spaces::HALTS, &key);
        let copy = copy.and_then(|f| f.map(|f| decode::<Halt>(&f)).transpose());
        match copy {
            Ok(Some(halt)) => {
                if newest.as_ref().is_none_or(|n| n.written < halt.written) {
                    newest = Some(halt);
                }
            }
            // a store from before the second copy has none
            Ok(None) => {}
            // not `?`: a halt has to arrive, whatever the disk says of this record
            Err(e @ (StoreError::Damaged { .. } | StoreError::Invalid(_))) => {
                tracing::error!(error = %e, "ceg: a copy of the record of an accord's halts is damaged");
                damaged = true;
            }
            Err(StoreError::Io(e)) => {
                tracing::error!(error = %e, "ceg: a copy of the record of an accord's halts cannot be read");
                not_read = Some(e);
            }
            Err(e) => return Err(e),
        }
    }
    if let Some(halt) = newest {
        let how = How::Whole;
        return Ok(Some(Found { halt, how }));
    }
    let how = match not_read {
        Some(e) if !store.absence().halts_not_read_at_open(&hash(accord)) => How::NotRead(e),
        None if !damaged => return Ok(None),
        _ => How::Damaged,
    };
    Ok(in_place_of_a_damaged_one(accord).map(|halt| Found { halt, how }))
}

/// At an open: for which accords the disk gives an error for the record, and no copy is whole. If it still does when it is asked, that is
/// taken for damage that stays.
pub(super) fn at_open(store: &CegStore) -> Result<(), StoreError> {
    let mut accords: BTreeMap<Vec<u8>, (bool, bool)> = BTreeMap::new();
    for key in store.facts(spaces::HALTS, &[], usize::MAX)? {
        let copy = store.fact(spaces::HALTS, &key);
        let (whole, not_read) = accords
            .entry(key[..key.len().min(32)].to_vec())
            .or_default();
        *whole |= copy.is_ok();
        *not_read |= matches!(copy, Err(StoreError::Io(_)));
    }
    for (accord, (whole, not_read)) in accords {
        if let (false, true, Ok(accord)) = (whole, not_read, accord.try_into()) {
            store.absence().halts_are_not_read_at_open(accord);
        }
    }
    Ok(())
}

/// Write both copies in one commit, over whatever is there.
pub(super) fn write(store: &CegStore, halt: Halt) -> Result<(), StoreError> {
    let last = read(store, &halt.accord)?.map_or(0, |found| found.halt.written);
    let now = crate::host::clock::now().timestamp_micros();
    let halt = Halt {
        // the clock, so that it is later than what a damaged record had, too
        written: now.max(last.saturating_add(1)),
        ..halt
    };
    change(store, &halt.accord, Some(&encode(&halt)?))
}

/// Take both copies away.
pub(super) fn forget(store: &CegStore, accord: &str) -> Result<(), StoreError> {
    change(store, accord, None)
}

fn change(store: &CegStore, accord: &str, value: Option<&[u8]>) -> Result<(), StoreError> {
    let keys = keys(accord);
    let changes = keys.each_ref().map(|key| Change {
        space: spaces::HALTS,
        key,
        value,
    });
    store.change(&changes)
}
