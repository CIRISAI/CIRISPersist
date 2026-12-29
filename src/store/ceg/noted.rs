//! The store, with one thing beside it: **a damaged fact that is met is counted**, whoever meets it and whatever it does
//! then ([`super::lost`]). So no part has to say so, and none can forget it.
use std::ops::Deref;
use std::path::Path;
use std::sync::Arc;

use ceg_store::index::RedbIndex;
use ceg_store::log::Change;
use ceg_store::store::{Kept, Opening, Settings};
use ceg_store::types::{Id, Number, Put, Space};
use ceg_store::{Error, Result};

use super::changed::{Broken, Changed, Entry, FactMark};
use super::later::Later;
use super::lost::Absence;
use super::quiet::Quiet;
use super::{CegRule, HostFiles};

pub(super) type Inner = ceg_store::store::Store<HostFiles, RedbIndex<HostFiles>, CegRule>;

pub(crate) struct Noted {
    store: Inner,
    absence: Absence,
    quiet: Quiet,
    later: Later,
    changed: Changed,
}

impl Noted {
    /// `folder`: where the store is, if it is on the machine's disk.
    pub(super) fn open(
        files: Arc<HostFiles>,
        index: impl FnOnce() -> Result<RedbIndex<HostFiles>>,
        rule: CegRule,
        settings: Settings,
        folder: Option<&Path>,
    ) -> Result<(Self, Opening)> {
        let (store, found) = Inner::open(files, index, rule, settings)?;
        let absence = Absence::new(&found, folder);
        let quiet = Quiet::default();
        let this = Self {
            store,
            absence,
            quiet,
            later: Later::default(),
            changed: Changed::default(),
        };
        Ok((this, found))
    }

    /// What is lost or damaged in it.
    pub(super) fn absence(&self) -> &Absence {
        &self.absence
    }

    /// Its flush when it is left alone.
    pub(super) fn quiet(&self) -> &Quiet {
        &self.quiet
    }

    /// These changes of facts wait for the next one, or until the store is left alone ([`super::later`]): no sync of their own. A crash
    /// loses them, and **no read of the store sees them before they are written**: ask [`Self::waiting`] too.
    ///
    /// # Errors
    /// Many waited and could not be written. They go on waiting.
    pub(crate) fn later(&self, changes: &[Change]) -> Result<()> {
        let done = self.later.add(&self.store, changes);
        self.quiet.wrote();
        // whoever asks for what waits sees it from now on, and not only when it is written
        self.changed.note(changes);
        done
    }

    /// The keys of this space that wait, and whether each is to be there. **Ask this first and [`Self::facts`] after it**: one that is
    /// written in between is in both then, and never in neither.
    pub(crate) fn waiting(&self, space: Space) -> Vec<(Vec<u8>, bool)> {
        self.later.of(space)
    }

    /// The store's own, behind what waits: how far its logs go is noted, and the index is left alone.
    pub(crate) fn note_the_end(&self) -> Result<()> {
        let written = self.later.write(&self.store);
        self.store.note_the_end()?;
        written
    }

    /// The store's own, behind what waits.
    pub(crate) fn flush(&self) -> Result<()> {
        let written = self.later.write(&self.store);
        self.store.flush()?;
        written
    }

    /// The store's own. What it writes or deletes is not named as damaged any more.
    pub(crate) fn change(&self, changes: &[Change]) -> Result<()> {
        let done = self.later.with(&self.store, changes);
        self.quiet.wrote();
        self.changed.note(changes);
        done?;
        self.absence.written(changes);
        Ok(())
    }

    /// Which facts changed since somebody looked, and the mark for the next look ([`super::changed`]). `None`: it cannot be said, and any
    /// answer that rests on a fact may be another. So it is always while records are lost.
    #[allow(dead_code)] // until step 3 reads it
    pub(crate) fn facts_changed_since(
        &self,
        mark: Option<&FactMark>,
    ) -> Option<(FactMark, Vec<Entry>)> {
        let broken = Broken {
            index: self.store.index_news().len(),
            met: self.absence.damages_met(),
        };
        if !self.absence.sure() {
            return None;
        }
        self.changed.since(mark, broken)
    }

    /// The store's own.
    pub(crate) fn fact(&self, space: Space, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let read = self.store.fact(space, key);
        if let Err(Error::Damaged { .. }) = read {
            self.absence.damaged_fact(space, key);
        }
        read
    }
}

/// The store's own writes. After each the store waits to be left alone ([`super::quiet`]).
macro_rules! writes {
    ($($name:ident($($arg:ident: $of:ty),*) -> $gives:ty;)*) => {
        impl Noted {$(
            pub(crate) fn $name(&self, $($arg: $of),*) -> Result<$gives> {
                let done = self.store.$name($($arg),*);
                self.quiet.wrote();
                done
            }
        )*}
    };
}
writes! {
    put(puts: &[Put]) -> Vec<Kept>;
    erase(row: &Id) -> usize;
    erase_voice(statement: &Id) -> bool;
    set_proof(number: Number, rules: u64, proof: &[u8]) -> ();
    set_proofs(proofs: &[(Number, u64, &[u8])]) -> ();
    put_piece(hash: &Id, len: u64, from: &mut dyn std::io::Read) -> bool;
    remove_piece(hash: &Id) -> bool;
}

/// All the rest, which reads.
impl Deref for Noted {
    type Target = Inner;

    fn deref(&self) -> &Inner {
        &self.store
    }
}
