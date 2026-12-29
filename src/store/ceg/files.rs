//! The files of a store: the system's, synced or not.
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ceg_store::files::{Durability, File, Files, SystemFile, SystemFiles};
use ceg_store::Result;

use super::footprint::PieceBytes;

/// The system's files in a folder. With [`Durability::BestEffort`] nothing is synced: that is for a store that is
/// to leave nothing behind. For tests also a disk that loses its power (`on_sim.rs`).
pub(crate) enum HostFiles {
    System {
        files: SystemFiles,
        durability: Durability,
        pieces: Arc<PieceBytes>,
    },
    #[cfg(any(test, feature = "ceg-under-test"))]
    Sim(ceg_store::sim::SimFiles),
}

/// One of them.
pub(crate) enum HostFile {
    System {
        file: SystemFile,
        durability: Durability,
        /// Of a piece's file, its name and who counts it.
        piece: Option<(String, Arc<PieceBytes>)>,
    },
    #[cfg(any(test, feature = "ceg-under-test"))]
    Sim(ceg_store::sim::SimFile),
}

impl HostFiles {
    pub(super) fn new(folder: &Path, durability: Durability) -> Result<Self> {
        Ok(Self::System {
            files: SystemFiles::new(folder)?,
            durability,
            pieces: Arc::new(PieceBytes::new(folder)),
        })
    }

    /// The count of the pieces' bytes that this layer keeps. The simulated disk has none.
    pub(super) fn pieces(&self) -> Option<Arc<PieceBytes>> {
        match self {
            Self::System { pieces, .. } => Some(pieces.clone()),
            #[cfg(any(test, feature = "ceg-under-test"))]
            Self::Sim(_) => None,
        }
    }

    /// The folder's lock. `None`: the simulated disk has no other process.
    pub(super) fn lock(&self) -> Result<Option<ceg_store::lock::Lock>> {
        match self {
            Self::System { files, .. } => files.lock().map(Some),
            #[cfg(any(test, feature = "ceg-under-test"))]
            Self::Sim(_) => Ok(None),
        }
    }
}

impl Files for HostFiles {
    type File = HostFile;

    fn open(&self, name: &str, create: bool) -> Result<Option<HostFile>> {
        match self {
            Self::System {
                files,
                durability,
                pieces,
            } => Ok(files.open(name, create)?.map(|file| HostFile::System {
                file,
                durability: *durability,
                piece: name
                    .starts_with("bytes/")
                    .then(|| (name.to_owned(), pieces.clone())),
            })),
            #[cfg(any(test, feature = "ceg-under-test"))]
            Self::Sim(files) => Ok(files.open(name, create)?.map(HostFile::Sim)),
        }
    }

    fn delete(&self, name: &str) -> Result<()> {
        match self {
            Self::System { files, pieces, .. } => {
                let _changing = pieces.changing(name);
                files.delete(name)
            }
            #[cfg(any(test, feature = "ceg-under-test"))]
            Self::Sim(files) => files.delete(name),
        }
    }

    fn names(&self, folder: &str) -> Result<Option<Vec<String>>> {
        match self {
            Self::System { files, .. } => files.names(folder),
            #[cfg(any(test, feature = "ceg-under-test"))]
            Self::Sim(files) => files.names(folder),
        }
    }

    fn free_space(&self) -> Result<Option<u64>> {
        match self {
            Self::System { files, .. } => files.free_space(),
            #[cfg(any(test, feature = "ceg-under-test"))]
            Self::Sim(files) => files.free_space(),
        }
    }

    fn durability(&self) -> Durability {
        match self {
            Self::System {
                files, durability, ..
            } => match durability {
                // what the volume says of itself
                Durability::Synced => files.durability(),
                Durability::BestEffort => Durability::BestEffort,
            },
            #[cfg(any(test, feature = "ceg-under-test"))]
            Self::Sim(files) => files.durability(),
        }
    }
}

impl File for HostFile {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        match self {
            Self::System { file, .. } => file.read_at(buf, at),
            #[cfg(any(test, feature = "ceg-under-test"))]
            Self::Sim(file) => file.read_at(buf, at),
        }
    }

    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        match self {
            Self::System { file, piece, .. } => {
                let _changing = piece.as_ref().and_then(|(n, p)| p.changing(n));
                file.write_at(buf, at)
            }
            #[cfg(any(test, feature = "ceg-under-test"))]
            Self::Sim(file) => file.write_at(buf, at),
        }
    }

    fn sync(&self) -> Result<()> {
        match self {
            Self::System {
                file, durability, ..
            } => match durability {
                Durability::Synced => file.sync(),
                Durability::BestEffort => Ok(()),
            },
            #[cfg(any(test, feature = "ceg-under-test"))]
            Self::Sim(file) => file.sync(),
        }
    }

    fn truncate(&self, len: u64) -> Result<()> {
        match self {
            Self::System { file, piece, .. } => {
                let _changing = piece.as_ref().and_then(|(n, p)| p.changing(n));
                file.truncate(len)
            }
            #[cfg(any(test, feature = "ceg-under-test"))]
            Self::Sim(file) => file.truncate(len),
        }
    }

    fn size(&self) -> Result<u64> {
        match self {
            Self::System { file, .. } => file.size(),
            #[cfg(any(test, feature = "ceg-under-test"))]
            Self::Sim(file) => file.size(),
        }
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
