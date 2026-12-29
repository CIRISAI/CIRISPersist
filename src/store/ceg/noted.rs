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

use super::lost::Absence;
use super::quiet::Quiet;
use super::{CegRule, HostFiles};

type Inner = ceg_store::store::Store<HostFiles, RedbIndex<HostFiles>, CegRule>;

pub(crate) struct Noted {
    store: Inner,
    absence: Absence,
    quiet: Quiet,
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

    /// The store's own. What it writes or deletes is not named as damaged any more.
    pub(crate) fn change(&self, changes: &[Change]) -> Result<()> {
        let done = self.store.change(changes);
        self.quiet.wrote();
        done?;
        self.absence.written(changes);
        Ok(())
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
