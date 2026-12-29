//! **Changes of facts that can wait**, so that they cost no sync of their own. Whoever makes one says so ([`super::noted::Noted::later`]); the
//! first are the proofs of statements, which are made when somebody reads, and a read is not to wait for the disk.
//!
//! They wait in memory and are written
//! - with the next change of facts, whoever makes it, in the same commit;
//! - before the flush: when the store is left alone ([`super::quiet`]), and at its end;
//! - by themselves when [`MANY`] wait.
//!
//! **A crash loses those that wait**, so only what can be made again, or is looked at again, belongs here. No read of the store sees them:
//! whoever has some asks for them too ([`super::noted::Noted::waiting`]).
//!
//! For one key the last word counts, whether it could wait or not. The lock is held over a write, so none comes in between.
use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use ceg_store::log::Change;
use ceg_store::types::Space;
use ceg_store::{Error, Result};

/// So many are written without anybody else's write.
pub(super) const MANY: usize = 4096;
/// So many at most go with a commit: 100 KB of proofs.
const IN_ONE: usize = 1024;
/// So many at most wait where the disk takes none.
const AT_MOST: usize = 262_144;

type Changes = BTreeMap<(Space, Vec<u8>), Option<Vec<u8>>>;

#[derive(Default)]
pub(super) struct Later(Mutex<Changes>);

type Store = super::noted::Inner;

impl Later {
    fn locked(&self) -> MutexGuard<'_, Changes> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn add(&self, store: &Store, changes: &[Change]) -> Result<()> {
        let mut waiting = self.locked();
        if waiting.len() >= AT_MOST {
            // a disk that takes nothing. They were allowed to be lost
            waiting.clear();
        }
        for c in changes {
            waiting.insert((c.space, c.key.to_vec()), c.value.map(<[u8]>::to_vec));
        }
        if waiting.len() < MANY {
            return Ok(());
        }
        write_all(store, &mut waiting)
    }

    /// The keys of this space that wait, and whether each is to be there.
    pub(super) fn of(&self, space: Space) -> Vec<(Vec<u8>, bool)> {
        let waiting = self.locked();
        let these = waiting
            .range((space, vec![])..)
            .take_while(|w| w.0 .0 == space);
        these.map(|((_, k), v)| (k.clone(), v.is_some())).collect()
    }

    /// Somebody's change, and in the same commit some of those that wait. If it does not go through they go on waiting.
    pub(super) fn with(&self, store: &Store, changes: &[Change]) -> Result<()> {
        let mut waiting = self.locked();
        if waiting.is_empty() || changes.is_empty() {
            // nobody waits here for another's write
            drop(waiting);
            return store.change(changes);
        }
        match write_some(store, &mut waiting, changes) {
            // Refused as it is, and nothing was written. Whoever makes this change is not to be refused for what others added
            Err(Error::Invalid(_)) => {
                store.change(changes)?;
                over(&mut waiting, changes);
                Ok(())
            }
            done => done,
        }
    }

    pub(super) fn write(&self, store: &Store) -> Result<()> {
        write_all(store, &mut self.locked())
    }
}

/// What was written now is newer than what waits for the same key.
fn over(waiting: &mut Changes, changes: &[Change]) {
    for c in changes {
        waiting.remove(&(c.space, c.key.to_vec()));
    }
}

fn write_all(store: &Store, waiting: &mut Changes) -> Result<()> {
    while !waiting.is_empty() {
        write_some(store, waiting, &[])?;
    }
    Ok(())
}

fn write_some(store: &Store, waiting: &mut Changes, with: &[Change]) -> Result<()> {
    let some = waiting.iter().take(IN_ONE);
    let mut all: Vec<Change> = some
        .map(|((space, key), value)| Change {
            space: *space,
            key,
            value: value.as_deref(),
        })
        .collect();
    let written = all.len();
    // last, for if a key is there twice the last one counts
    all.extend(with.iter().copied());
    store.change(&all)?;
    for _ in 0..written {
        waiting.pop_first();
    }
    over(waiting, with);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::ceg::{spaces, CegBackend};

    const SPACE: Space = spaces::VOICE_PROOF;

    async fn at(folder: &std::path::Path) -> CegBackend {
        CegBackend::open(folder).await.unwrap()
    }

    fn put(key: &[u8]) -> Change<'_> {
        let (space, value) = (SPACE, Some(&b""[..]));
        Change { space, key, value }
    }

    fn delete(key: &[u8]) -> Change<'_> {
        let (space, value) = (SPACE, None);
        Change { space, key, value }
    }

    /// Something of somebody else.
    fn other(key: &[u8]) -> Change<'_> {
        let (space, value) = (spaces::DEVICE, Some(&b"1"[..]));
        Change { space, key, value }
    }

    fn kept(ceg: &CegBackend) -> Vec<Vec<u8>> {
        ceg.open.store.facts(SPACE, &[], usize::MAX).unwrap()
    }

    fn waits(ceg: &CegBackend) -> Vec<(Vec<u8>, bool)> {
        ceg.open.store.waiting(SPACE)
    }

    const NONE: [(Vec<u8>, bool); 0] = [];

    #[tokio::test]
    async fn it_waits_and_goes_with_the_next_change() {
        let folder = tempfile::tempdir().unwrap();
        let ceg = at(folder.path()).await;
        let store = &ceg.open.store;
        store.change(&[put(b"old")]).unwrap();
        store.later(&[put(b"a"), delete(b"old")]).unwrap();
        assert_eq!(kept(&ceg), [b"old".to_vec()], "it waits");
        let both = [(b"a".to_vec(), true), (b"old".to_vec(), false)];
        assert_eq!(waits(&ceg), both);
        assert_eq!(store.waiting(SPACE - 1), NONE);
        assert_eq!(store.waiting(SPACE + 1), NONE);
        store.change(&[other(b"x")]).unwrap();
        assert_eq!(kept(&ceg), [b"a".to_vec()]);
        assert_eq!(waits(&ceg), NONE);
        let x = store.fact(spaces::DEVICE, b"x").unwrap();
        assert_eq!(x.as_deref(), Some(&b"1"[..]));
    }

    #[tokio::test]
    async fn the_last_word_counts() {
        let folder = tempfile::tempdir().unwrap();
        let ceg = at(folder.path()).await;
        let store = &ceg.open.store;
        // both wait
        store.later(&[put(b"a"), put(b"b")]).unwrap();
        store.later(&[delete(b"a")]).unwrap();
        // one waits, and a change that does not wait says otherwise, with more waiting than go in one commit
        store.later(&[put(b"z")]).unwrap();
        let more: Vec<[u8; 2]> = (0..IN_ONE)
            .map(|n| u16::try_from(n).unwrap().to_be_bytes())
            .collect();
        let more: Vec<Change> = more.iter().map(|k| put(&k[..])).collect();
        store.later(&more).unwrap();
        store.change(&[delete(b"b"), delete(b"z")]).unwrap();
        store.flush().unwrap();
        assert_eq!(kept(&ceg).len(), more.len());
        assert!(kept(&ceg).iter().all(|k| k.len() == 2));
    }

    #[tokio::test]
    async fn a_change_that_is_refused_loses_none_and_one_that_waits_refuses_no_other() {
        let folder = tempfile::tempdir().unwrap();
        let ceg = at(folder.path()).await;
        let store = &ceg.open.store;
        let too_long = vec![1; 5000];
        store.later(&[put(b"a")]).unwrap();
        store.change(&[other(&too_long)]).unwrap_err();
        assert_eq!(waits(&ceg), [(b"a".to_vec(), true)]);
        store.later(&[put(&too_long)]).unwrap();
        store.change(&[other(b"x"), delete(b"a")]).unwrap();
        let x = store.fact(spaces::DEVICE, b"x").unwrap();
        assert_eq!(x.as_deref(), Some(&b"1"[..]));
        assert_eq!(
            waits(&ceg),
            [(too_long, true)],
            "the newer word was written"
        );
    }

    #[tokio::test]
    async fn the_end_and_the_quiet_write_them() {
        let folder = tempfile::tempdir().unwrap();
        let ceg = at(folder.path()).await;
        ceg.open.store.later(&[put(b"a")]).unwrap();
        drop(ceg);
        let ceg = at(folder.path()).await;
        assert_eq!(kept(&ceg), [b"a".to_vec()]);
        // nobody writes anything else
        ceg.open.store.later(&[put(b"b")]).unwrap();
        for _ in 0..100 {
            if kept(&ceg).len() == 2 {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        panic!("it was not written when the store was left alone");
    }

    #[tokio::test]
    async fn many_are_written_by_themselves() {
        let folder = tempfile::tempdir().unwrap();
        let ceg = at(folder.path()).await;
        let store = &ceg.open.store;
        let keys: Vec<_> = (0..MANY).map(usize::to_be_bytes).collect();
        let all: Vec<Change> = keys.iter().map(|k| put(&k[..])).collect();
        store.later(&all[1..]).unwrap();
        assert_eq!(kept(&ceg).len(), 0);
        store.later(&all[..1]).unwrap();
        assert_eq!(kept(&ceg).len(), MANY);
        assert_eq!(waits(&ceg), NONE);
    }

    /// Others write without a pause while keys are put later and deleted at once: none of them comes back.
    #[test]
    fn a_write_under_way_brings_nothing_back() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let folder = tempfile::tempdir().unwrap();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let ceg = runtime.block_on(at(folder.path()));
        let (store, done) = (&ceg.open.store, AtomicBool::new(false));
        std::thread::scope(|s| {
            s.spawn(|| {
                while !done.load(Ordering::SeqCst) {
                    store.change(&[other(b"x")]).unwrap();
                }
            });
            let came_back = (0_u32..300).find(|n| {
                let keys: Vec<_> = (0_u32..100).map(|k| (n * 100 + k).to_be_bytes()).collect();
                let puts: Vec<Change> = keys.iter().map(|k| put(&k[..])).collect();
                store.later(&puts).unwrap();
                let gone: Vec<Change> = keys.iter().map(|k| delete(&k[..])).collect();
                store.change(&gone).unwrap();
                !kept(&ceg).is_empty()
            });
            done.store(true, Ordering::SeqCst);
            assert_eq!(came_back, None);
        });
        store.flush().unwrap();
        assert!(kept(&ceg).is_empty());
    }
}
