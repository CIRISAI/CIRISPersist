//! **A file of SQLite that is not in its last form**, brought to it as each start of an older release did: a store of the first edition is replaced by an empty one
//! ([`crate::store::edition_upgrade`]), and one of an earlier release gets the migrations up to V320 and what they left to the program.
use std::path::Path;

use crate::store::edition_upgrade::{sqlite, StoreFinding, UpgradeMode};
use crate::store::sqlite::SqliteBackend;
use crate::store::{Error, HostStoreProfile};

/// False: nothing is in the file, as before the first start of a node.
pub(super) fn brought_up(old: &Path) -> Result<bool, Error> {
    let path = old
        .to_str()
        .ok_or_else(|| Error::Backend("its path is no text".into()))?;
    // a store that Persist did not make, or one under a legal hold, is refused here
    let found = sqlite::upgrade(path, UpgradeMode::Delete)?;
    if found.finding == StoreFinding::Absent {
        return Ok(false);
    }
    let mut c = SqliteBackend::open_writer(path, HostStoreProfile::Native)?;
    crate::store::old_sqlite::bring_up(&mut c)?;
    Ok(true)
}
