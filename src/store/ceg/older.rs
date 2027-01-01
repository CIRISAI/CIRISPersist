//! **The file of the older store that this one was moved from, where something is in it still.** At the start that moved it all is in it, for the next start is to read
//! all of this store before it goes (`store::moving`). Something that is erased here would be in that file still, so the file is emptied first.
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Mutex, MutexGuard, PoisonError};

use ceg_store::{Error, Result};

use crate::store::moving::at_open;
pub(super) use crate::store::moving::over::Goes;
use crate::store::moving::over::{OldFile, Refused};

pub(super) struct Older {
    /// Whether something can be in it, so that an erasure in any other store takes no lock.
    holds: AtomicBool,
    file: Mutex<at_open::Older>,
}

impl Default for Older {
    fn default() -> Self {
        Self {
            holds: AtomicBool::new(false),
            file: Mutex::new(at_open::Older {
                is: OldFile::Empty,
                kept: None,
            }),
        }
    }
}

impl Older {
    fn file(&self) -> MutexGuard<'_, at_open::Older> {
        self.file.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What the move has left, before anybody has the store.
    pub(super) fn is(&self, older: at_open::Older) {
        self.holds.store(older.kept.is_some(), SeqCst);
        *self.file() = older;
    }

    /// For the host.
    pub(super) fn said(&self) -> OldFile {
        self.file().is.clone()
    }

    /// **Before this is erased here.** An error: the old file has it, and could not be emptied. Then nothing may be erased here, for somebody would be told that it is gone.
    /// A file that is damaged stops no erasure: nobody can read it by this program, and the host is told to remove it.
    pub(super) fn goes_first(&self, what: Goes<'_>) -> Result<()> {
        if !self.holds.load(SeqCst) {
            return Ok(());
        }
        let mut file = self.file();
        let Some(kept) = &mut file.kept else {
            return Ok(());
        };
        let why = match kept.goes_first(what) {
            Ok(false) => return Ok(()),
            Ok(true) => {
                (file.is, file.kept) = (OldFile::Empty, None);
                self.holds.store(false, SeqCst);
                return Ok(());
            }
            Err(Refused::Sqlite(e)) if is_damaged(&e) => {
                let why = format!("it is damaged, so nothing can be taken out of it. Remove the file: {e}");
                tracing::error!(why, "ceg: the older store's file");
                file.is = OldFile::Holds(why);
                return Ok(());
            }
            Err(e) => format!("the older store's file could not be emptied, so what is in it cannot be erased yet: {e}"),
        };
        tracing::error!(why, "ceg");
        file.is = OldFile::Holds(why.clone());
        Err(Error::Io(std::io::Error::other(why)))
    }
}

fn is_damaged(e: &rusqlite::Error) -> bool {
    use rusqlite::ErrorCode::{DatabaseCorrupt, NotADatabase};
    matches!(e.sqlite_error_code(), Some(DatabaseCorrupt | NotADatabase))
}
