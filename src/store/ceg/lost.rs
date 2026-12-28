//! **The state "records lost".** In SQLite one file holds everything, and a lost record there is a broken database. Here
//! the statements can stay while this device's own facts are lost, and then "there is no such fact" may be a lie. Where
//! that lie does harm (a row without a fold record counts as concluded, a blob without a tombstone as not taken down),
//! it must not be told.
//!
//! - An open that is told of loss in the log of facts, and cannot say which facts were lost, writes one fact with what it
//!   was told (`spaces::RECORDS_LOST`), before it does anything else.
//! - The fact lasts. No later open and nothing else in step 2 takes it away.
//! - In this state [`Absence::is_sure`] is an error, and whoever looked for a fact and found none gives that error in place
//!   of "none".
//!
//! A fact whose **value** is damaged is not this: its key is known, and reading it says "damaged" for that key alone.
use ceg_store::log::Change;
use ceg_store::store::Opening;

use super::{spaces, BackendError, CegStore};

const KEY: &[u8] = &[0];

/// Whether "there is no such fact" can be believed. It is decided at the open and does not change while the store is
/// open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Absence {
    sure: bool,
}

impl Absence {
    /// Go on if a fact that `function` did not find is really not there.
    ///
    /// # Errors
    /// Facts were lost, and it may have been one of them. The error is the type's `Backend`, which no caller reads as
    /// "none".
    pub(crate) fn is_sure<E: BackendError>(self, function: &str) -> Result<(), E> {
        if self.sure {
            return Ok(());
        }
        Err(E::backend(format!(
            "ceg: {function}: records lost: this store has lost facts, and nobody knows which, so it cannot say \
             that there is none"
        )))
    }

    /// The same without an error, for who can only leave something undone.
    #[allow(dead_code)] // until the part "blobs" asks at an open; tests ask it
    pub(super) fn sure(self) -> bool {
        self.sure
    }
}

/// What the open told of loss among the facts, if it did.
///
/// This is on the safe side: it counts all damage in the files of the facts, also where a head can still be read and
/// only a value is damaged. The store does not say yet which of the two it is.
fn told(found: &Opening) -> Option<String> {
    let of_facts = |file: &str| file.starts_with("own-") || file == "newest-own";
    let told: Vec<String> = found
        .damage
        .iter()
        .filter(|d| of_facts(&d.file))
        .map(|d| format!("{} at {}, {} bytes", d.file, d.at, d.len))
        .collect();
    (!told.is_empty()).then(|| told.join("; "))
}

/// For a store that has just been opened, before anybody else looks at its facts.
pub(super) fn at_open(store: &CegStore, found: &Opening) -> Result<Absence, ceg_store::Error> {
    if let Some(told) = told(found) {
        tracing::error!(%told, "ceg: records lost: this store does not know any more what it does not hold");
        store.change(&[Change {
            space: spaces::RECORDS_LOST,
            key: KEY,
            value: Some(told.as_bytes()),
        }])?;
    }
    // that the fact is there says enough, also when its value cannot be read
    let lost = !store.facts(spaces::RECORDS_LOST, &[], 1)?.is_empty();
    Ok(Absence { sure: !lost })
}
