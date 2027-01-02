//! One process at a time: `<store>/lock`.
//!
//! The lock is the system's (`flock`, on Windows `LockFileEx`), on the open file and not on its being there:
//! when its process ends in any way the system lets it go. The file itself stays; deleting it would let two
//! processes each hold a lock on a file of the same name.
//!
//! It is let go by saying so, not only by closing the file. On Unix a child that is being started has a copy of
//! every open file until its own program begins, and the lock is held as long as there is a copy: a store that was
//! closed would be `Locked` for a moment more, though nobody has it. An explicit unlock counts for all copies at
//! once. On Windows a child gets no copy (`std` opens files that are not inherited), but how soon the system lets
//! go of the lock of a closed file "depends upon available system resources", and Microsoft recommends the same.
//!
//! What stays: if the process is killed while it starts a child, the lock is held until that child's program
//! begins.
//!
//! A process made by `fork` that starts no program of its own shares the lock. It is let go when the process that
//! took it says so, or when both have ended. The child cannot let it go by dropping its copy of this.
//!
//! **An iPhone that refuses the lock.** Whether one does is not known: CIRISPersist#100 was put down to `flock`, but
//! what helped there was about opening the file. An app that does not start would be worse than a store without this
//! guard, for no other app gets at its files (an extension does, where the app shares the folder with one). So there,
//! and nowhere else, the store goes on, and a list in this process keeps a second open in the same process out;
//! [`Lock::keeps_others_out`] says so. The lock of `fcntl` would be no way out: Apple's system asks the same question
//! of its sandbox for both, and that lock is lost when the process closes any copy of the file.
use crate::{Error, Result};
use std::{fs, io, path::Path, sync};

/// A file, by its volume and its number there.
type Id = (u64, u64);

/// What this process has open without a lock of the system.
static ALONE: sync::Mutex<Vec<Id>> = sync::Mutex::new(Vec::new());

fn alone() -> sync::MutexGuard<'static, Vec<Id>> {
    ALONE.lock().unwrap_or_else(sync::PoisonError::into_inner)
}

/// The store's lock. It is let go when this is dropped, or when the process ends.
#[derive(Debug)]
pub struct Lock {
    file: fs::File,
    /// Its place in [`ALONE`], where the system refused the lock.
    alone: Option<Id>,
    /// The process that took it. A copy in a forked child is not the child's to let go.
    process: u32,
}

impl Drop for Lock {
    fn drop(&mut self) {
        if self.process != std::process::id() {
            return;
        }
        if let Some(mine) = self.alone {
            alone().retain(|id| *id != mine);
        } else {
            // if this fails, closing the file does it
            let _ = fs4::fs_std::FileExt::unlock(&self.file);
        }
    }
}

impl Lock {
    /// Take the lock of the store in this folder, without waiting. `Error::Locked`: somebody has it, in
    /// another process or in this one.
    pub fn take(folder: &Path) -> Result<Lock> {
        let file = fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(folder.join("lock"));
        let file = file.map_err(|e| match e.kind() {
            io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => Error::Full,
            _ => Error::Io(e),
        })?;
        let alone = match by_system(&file) {
            Ok(true) => None,
            Ok(false) => return Err(Error::Locked),
            Err(e) if goes_on_without(&e) => Some(take_alone(&file)?),
            Err(e) => return Err(e.into()),
        };
        Ok(Lock { file, alone, process: std::process::id() })
    }

    /// Whether the system keeps other processes out. `false`: it refused the lock, and only this process knows of it.
    pub fn keeps_others_out(&self) -> bool {
        self.alone.is_none()
    }
}

fn by_system(file: &fs::File) -> io::Result<bool> {
    #[cfg(all(test, unix))]
    if let Some((e, _)) = tests::REFUSED.get() {
        return Err(io::Error::from_raw_os_error(e));
    }
    fs4::fs_std::FileExt::try_lock_exclusive(file)
}

/// The system has no lock for us, and no other program gets at our files.
fn goes_on_without(e: &io::Error) -> bool {
    let phone = cfg!(target_os = "ios");
    #[cfg(all(test, unix))]
    let phone = tests::REFUSED.get().and_then(|(_, phone)| phone).unwrap_or(phone);
    // Apple has two numbers for "not supported", and `std` has no kind for this one
    let enotsup = cfg!(target_vendor = "apple") && e.raw_os_error() == Some(45);
    phone && (enotsup || matches!(e.kind(), io::ErrorKind::PermissionDenied | io::ErrorKind::Unsupported))
}

#[cfg(unix)]
fn take_alone(file: &fs::File) -> Result<Id> {
    use std::os::unix::fs::MetadataExt;
    let of = file.metadata()?;
    let (id, mut all) = ((of.dev(), of.ino()), alone());
    if all.contains(&id) {
        return Err(Error::Locked);
    }
    all.push(id);
    Ok(id)
}

/// Never asked: [`goes_on_without`] is for a phone.
#[cfg(not(unix))]
fn take_alone(_: &fs::File) -> Result<Id> {
    Err(Error::Locked)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::path::PathBuf;

    // as the systems number them: the first three alike on every Unix
    const PERM: i32 = 1;
    const IO: i32 = 5;
    const ACCESS: i32 = 13;
    const LINUX: bool = cfg!(any(target_os = "linux", target_os = "android"));
    const NOLCK: i32 = if LINUX { 37 } else { 77 };
    const NOSYS: i32 = if LINUX { 38 } else { 78 };
    const NOTSUP: i32 = if LINUX { 95 } else { 45 };
    const OPNOTSUPP: i32 = if LINUX { 95 } else { 102 };

    thread_local! {
        /// What the system answers this thread instead of a lock, and whether this is a phone (`None`: as it is).
        pub(super) static REFUSED: Cell<Option<(i32, Option<bool>)>> = const { Cell::new(None) };
    }

    fn folder(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ceg-lock-{name}-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Two stores at once, each once, and letting go of one leaves the other.
    #[test]
    fn a_phone_that_refuses_the_lock_opens_a_store_once() {
        let (a, b) = (folder("phone-a"), folder("phone-b"));
        for no in [PERM, ACCESS, NOTSUP, OPNOTSUPP, NOSYS] {
            REFUSED.set(Some((no, Some(true))));
            let one = Lock::take(&a).unwrap_or_else(|e| panic!("{no:?}: {e}"));
            let two = Lock::take(&b).unwrap();
            assert!(!one.keeps_others_out() && !two.keeps_others_out());
            assert!(matches!(Lock::take(&a), Err(Error::Locked)), "twice");
            drop(two);
            assert!(matches!(Lock::take(&a), Err(Error::Locked)), "the other one's place went too");
            drop(Lock { file: one.file.try_clone().unwrap(), alone: one.alone, process: one.process + 1 });
            assert!(matches!(Lock::take(&a), Err(Error::Locked)), "a child let go of its parent's place");
            drop(one);
            drop(Lock::take(&a).expect("it was let go"));
        }
        REFUSED.set(None);
        assert!(Lock::take(&a).unwrap().keeps_others_out());
        [a, b].iter().for_each(|dir| fs::remove_dir_all(dir).unwrap());
    }

    /// A fault of the disk or a full list of locks is no refusal, and anywhere but on a phone nothing goes on.
    #[test]
    fn nobody_else_goes_on_without_a_lock() {
        let dir = folder("refused");
        let phone = cfg!(target_os = "ios");
        let cases = [(PERM, Some(false)), (NOTSUP, Some(false)), (NOLCK, Some(true)), (IO, Some(true))];
        for (no, as_if) in cases.into_iter().chain([(PERM, None)].into_iter().filter(|_| !phone)) {
            REFUSED.set(Some((no, as_if)));
            let said = Lock::take(&dir);
            assert!(matches!(&said, Err(Error::Io(e)) if e.raw_os_error() == Some(no)), "{no:?}: {said:?}");
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A copy of the open file is what a child has after `fork`.
    #[test]
    fn only_who_took_it_lets_it_go() {
        let dir = folder("copy");
        let lock = Lock::take(&dir).unwrap();
        let copy = |process| Lock { file: lock.file.try_clone().unwrap(), alone: None, process };
        drop(copy(lock.process + 1));
        assert!(matches!(Lock::take(&dir), Err(Error::Locked)), "a child let go of its parent's lock");
        let child = copy(lock.process + 1);
        drop(lock);
        Lock::take(&dir).expect("a child keeps the lock that its parent let go");
        drop(child);
        fs::remove_dir_all(&dir).unwrap();
    }
}
