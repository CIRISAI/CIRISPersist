//! v63.4.1 -- **where SQLite puts its temporary files on a system that offers no
//! folder for them.**
//!
//! SQLite writes a temporary file when a statement's undo journal outgrows
//! memory, when it sorts to build an index, and for a VACUUM. On Unix it looks
//! in `SQLITE_TMPDIR`, `TMPDIR`, `/var/tmp`, `/usr/tmp`, `/tmp` and the working
//! directory. In a container with a read-only root none can be written, and nor
//! in an Android app whose host sets no `TMPDIR`. Such a statement then ends with
//! `disk I/O error`: an upgrade of a full store failed at every start. Where
//! none can be written, the store's own folder is used: it is writable, and it
//! is private to the app.

use std::path::{Path, PathBuf};

use rusqlite::Connection;

/// The folders SQLite tries by itself, in its order (`unixTempFileDir`).
fn searched() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = ["SQLITE_TMPDIR", "TMPDIR"]
        .iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .collect();
    out.extend(["/var/tmp", "/usr/tmp", "/tmp", "."].map(PathBuf::from));
    out
}

/// Can a file be made in `dir`? Asked by making one: a permission bit does not
/// say that a volume is mounted read-only.
fn writable(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    let probe = dir.join(format!(".ciris-persist-{}", uuid::Uuid::new_v4()));
    let made = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
        .is_ok();
    if made {
        let _ = std::fs::remove_file(&probe);
    }
    made
}

/// The folder SQLite would use of `searched`, or else `own` where that can be
/// written; `None` when SQLite needs no help, or none can be given.
fn own_folder_needed(searched: &[PathBuf], own: &Path) -> Option<PathBuf> {
    if searched.iter().any(|d| writable(d)) {
        return None;
    }
    writable(own).then(|| own.to_path_buf())
}

/// The folder set for SQLite by [`use_a_temporary_directory`], if any.
pub(crate) fn set_directory(conn: &Connection) -> Option<PathBuf> {
    conn.query_row("PRAGMA temp_store_directory", [], |r| r.get::<_, String>(0))
        .ok()
        .filter(|d| !d.is_empty())
        .map(PathBuf::from)
}

/// The folder SQLite puts temporary files in now; the process's where none of
/// its own can be written.
pub(crate) fn directory(conn: &Connection) -> PathBuf {
    set_directory(conn)
        .or_else(|| searched().into_iter().find(|d| writable(d)))
        .unwrap_or_else(std::env::temp_dir)
}

/// Give SQLite the store's own folder for its temporary files, where the system
/// has none for them. The setting is the process's; one made before stays. A
/// store in memory has no folder, and a build with no file system can write
/// none: nothing is set for either.
pub(crate) fn use_a_temporary_directory(conn: &Connection) {
    if set_directory(conn).is_some() {
        return;
    }
    let Some(own) = crate::store::sqlite_erasure_floor::main_file(conn)
        .and_then(|f| f.parent().map(Path::to_path_buf))
        .filter(|d| !d.as_os_str().is_empty())
    else {
        return;
    };
    let Some(dir) = own_folder_needed(&searched(), &own) else {
        return;
    };
    let text = dir.to_string_lossy().replace('\'', "''");
    match conn.execute_batch(&format!("PRAGMA temp_store_directory = '{text}'")) {
        Ok(()) => tracing::info!("no temporary folder: SQLite uses the store's own"),
        Err(e) => tracing::warn!(error = %e, "SQLite has no folder for temporary files"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_stores_own_folder_is_used_only_where_the_system_has_none() {
        let own = tempfile::tempdir().unwrap();
        let sys = tempfile::tempdir().unwrap();
        let gone = sys.path().join("not-there");
        assert_eq!(
            own_folder_needed(&[gone.clone(), sys.path().to_path_buf()], own.path()),
            None,
            "a folder SQLite finds by itself"
        );
        assert_eq!(
            own_folder_needed(std::slice::from_ref(&gone), own.path()),
            Some(own.path().to_path_buf())
        );
        assert_eq!(own_folder_needed(&[], &gone), None, "none can be given");
        assert_eq!(
            std::fs::read_dir(own.path()).unwrap().count(),
            0,
            "the probe leaves nothing"
        );
    }
}
