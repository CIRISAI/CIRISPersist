//! The files of a store: the system's, synced or not.
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ceg_store::files::{Durability, File, Files, SystemFile, SystemFiles};
use ceg_store::Result;

use super::footprint::PieceBytes;

/// The system's files in a folder. With [`Durability::BestEffort`] nothing is synced: that is for a store that is
/// to leave nothing behind.
pub(crate) struct HostFiles {
    files: SystemFiles,
    durability: Durability,
    pieces: Arc<PieceBytes>,
}

/// One of them.
pub(crate) struct HostFile {
    file: SystemFile,
    durability: Durability,
    /// Of a piece's file, its name and who counts it.
    piece: Option<(String, Arc<PieceBytes>)>,
}

impl HostFiles {
    pub(super) fn new(folder: &Path, durability: Durability) -> Result<Self> {
        Ok(Self {
            files: SystemFiles::new(folder)?,
            durability,
            pieces: Arc::new(PieceBytes::new(folder)),
        })
    }

    pub(super) fn lock(&self) -> Result<ceg_store::lock::Lock> {
        self.files.lock()
    }

    /// The count of the pieces' bytes that this layer keeps.
    pub(super) fn pieces(&self) -> Arc<PieceBytes> {
        self.pieces.clone()
    }
}

impl Files for HostFiles {
    type File = HostFile;

    fn open(&self, name: &str, create: bool) -> Result<Option<HostFile>> {
        let durability = self.durability;
        Ok(self.files.open(name, create)?.map(|file| HostFile {
            file,
            durability,
            piece: name
                .starts_with("bytes/")
                .then(|| (name.to_owned(), self.pieces.clone())),
        }))
    }

    fn delete(&self, name: &str) -> Result<()> {
        let _changing = self.pieces.changing(name);
        self.files.delete(name)
    }

    fn names(&self, folder: &str) -> Result<Option<Vec<String>>> {
        self.files.names(folder)
    }

    fn free_space(&self) -> Result<Option<u64>> {
        self.files.free_space()
    }

    fn durability(&self) -> Durability {
        match self.durability {
            // what the volume says of itself
            Durability::Synced => self.files.durability(),
            Durability::BestEffort => Durability::BestEffort,
        }
    }
}

impl File for HostFile {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        self.file.read_at(buf, at)
    }

    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        let _changing = self.piece.as_ref().and_then(|(n, p)| p.changing(n));
        self.file.write_at(buf, at)
    }

    fn sync(&self) -> Result<()> {
        match self.durability {
            Durability::Synced => self.file.sync(),
            Durability::BestEffort => Ok(()),
        }
    }

    fn truncate(&self, len: u64) -> Result<()> {
        let _changing = self.piece.as_ref().and_then(|(n, p)| p.changing(n));
        self.file.truncate(len)
    }

    fn size(&self) -> Result<u64> {
        self.file.size()
    }
}

/// A folder of its own among the system's temporary files, removed when this goes. A process that is killed
/// leaves it there.
pub(super) struct TemporaryFolder(PathBuf);

impl TemporaryFolder {
    /// The name only: the store makes the folder.
    pub(super) fn new() -> Self {
        let name = format!("ciris-ceg-{}", uuid::Uuid::new_v4());
        Self(std::env::temp_dir().join(name))
    }

    pub(super) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TemporaryFolder {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.0) {
            tracing::debug!(error = %e, "ceg: a temporary folder was not removed");
        }
    }
}
