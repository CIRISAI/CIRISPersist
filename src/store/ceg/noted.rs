//! The store, with one thing beside it: **a damaged fact that is met is counted**, whoever meets it and whatever it does
//! then ([`super::lost`]). So no part has to say so, and none can forget it.
use std::ops::Deref;
use std::path::Path;
use std::sync::Arc;

use ceg_store::index::RedbIndex;
use ceg_store::store::{Opening, Settings};
use ceg_store::types::Space;
use ceg_store::{Error, Result};

use super::lost::Absence;
use super::{CegRule, HostFiles};

type Inner = ceg_store::store::Store<HostFiles, RedbIndex<HostFiles>, CegRule>;

pub(crate) struct Noted {
    store: Inner,
    absence: Absence,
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
        Ok((Self { store, absence }, found))
    }

    /// What is lost or damaged in it.
    pub(super) fn absence(&self) -> &Absence {
        &self.absence
    }

    /// The store's own. What it writes or deletes is not named as damaged any more.
    pub(crate) fn change(&self, changes: &[ceg_store::log::Change]) -> Result<()> {
        self.store.change(changes)?;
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

/// All the rest.
impl Deref for Noted {
    type Target = Inner;

    fn deref(&self) -> &Inner {
        &self.store
    }
}
