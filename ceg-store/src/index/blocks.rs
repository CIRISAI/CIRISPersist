//! redb's file over the file layer: the only way redb reaches a disk.
//!
//! redb trusts a file that was closed cleanly, and its documentation says that it may panic on one that was
//! altered. Nothing in this crate may panic on what it reads, so every block is checked here before redb sees
//! it: each block that redb is given is what redb wrote there last, or it is given an error.
//!
//! **The rule for the whole: an open gives the newest confirmed state, or none.** An older one is wrong even if it is whole,
//! for the log goes on by the word of a flush: it drops what the index no longer needs, and an index from before still
//! has the places there. Where there is none the index is made again from the log.
//!
//! # The file
//!
//! ```text
//! head A [4096] · head B [4096] · then groups of: sums [4096] · 1024 blocks of redb's file, [4096] each
//! head: magic [8] · sequence u64 · length of redb's file u64 · crc32 u32 · sum of the sums u32 · redb's own head [480]
//! sums: a crc32 for each block of the group, made over the block's number and its bytes; 0: never written
//! ```
//!
//! redb's first block holds its own head (320 bytes), written in place. It lives in ours instead.
//!
//! # What makes it safe
//!
//! - A sync writes the changed sums and the head with the next sequence number, into the place that has not the
//!   newest head, and then syncs the file. So there is always one whole head from a finished sync, and
//!   redb's head and its file's length change together or not at all. A shorter length has a sync of its own, and the file is
//!   cut behind it; where a process ends in between, the next open cuts it.
//! - **When redb has gone over to its next commit, both places get that head before the sync is done**, which
//!   takes one more sync. From then on redb writes over what only the commit before could reach, and the older head
//!   would lead there. It must not be there: a head that is damaged later looks like one that a power cut tore, and
//!   then the open takes the other. An open does the same if the last process did not come to it.
//! - **Until an open has found the file of use it changes nothing in it** ([`Blocks::accept`]), so that the store can write down why it is
//!   not before anything is gone: a process that is killed in between finds the same again. **That redb writes no block and sets no length
//!   while it opens a file is a claim about redb 4.6.0**, refused here if it is not so. Then every open would throw a sound index away and
//!   make it again: `a_sound_index_is_never_thrown_away` in `tests/index_full.rs` holds it.
//! - **All of it rests on syncs that are kept.** On a volume that says of a sync that it was done, and it was not, a
//!   power cut can leave a mix of two times under sums that are right, above all if a head is damaged too
//!   (`tests/index_no_syncs.rs` counts it). Then the index may say something wrong or redb may panic. The index catches
//!   a panic in an open or in closing, the store the others. **A panic where the host is built with `panic = "abort"`,
//!   or a panic during another panic, ends the process and nobody can catch it.** Closing an index that is broken where
//!   nobody has read did that about once in 750 times, over bytes that a test had forged; no disk that keeps syncs has
//!   made such bytes in any run.
//!   So the head has a sum of all the sums, and where [`crate::files::Durability`] promises nothing an open reads them all, 4 KB
//!   for 4 MB of the index, and compares: a mix of two times does not pass, but for a chance of one in 4 billion. Nor
//!   does the file that a cut in the middle of a flush leaves, and the index is made again: 0.2 s for 20,000 rows,
//!   2.2 s for 200,000 and 13.1 s for 1,000,000 rows of 600 bytes, as part D measured. The store makes it again there
//!   anyway, unless the last close wrote down, in the file `closed`, that it ended just where the log ends now. That
//!   word alone is no proof, for such a disk may have kept it and lost blocks from before it.
//!   Where syncs are kept nobody compares, but in a program that a panic ends, so that a cut there costs no index. After one the sum may be wrong for good
//!   there, which no one sees unless the volume changes its word: then the index is made again once.
//!   **What stays: a drive that lies and still says `Synced`.**
//! - redb never writes over a block that its last safe commit can reach, and with its two-phase commit it
//!   names new blocks only after a sync of them. So a block or a sum that a power cut tore is one nobody
//!   reads. A sums block is written in place, but the sums of all other blocks in it stay the same bytes.
//! - A write that finds no room leaves the file as sound as it was: what redb writes before a sync is what nobody reads yet, and
//!   the sums of a group take their room before its first block does, so that they and the heads are written in place. A
//!   file system that wants room to write over what is there (btrfs, ZFS) can refuse that too, and then the index may be lost.
//! - A file whose bytes do not match, or whose sync failed, is emptied (`spoil`): the index costs seconds
//!   to make again, and what a disk holds after a failed sync is not known.
use crate::{files::File, Error, Result};
use std::{
    collections::BTreeMap,
    fmt, io,
    sync::{
        atomic::{AtomicBool, Ordering::SeqCst},
        Arc, Mutex, MutexGuard, PoisonError,
    },
};

const BLOCK: usize = 4096;
const GROUP: u64 = 1024;
/// Its last byte is the format of all that is in the file, the tables of `in_redb` too: raise `FORMAT` when any
/// of it changes.
const MAGIC: [u8; 8] = [b'c', b'e', b'g', b'i', b'd', b'x', 0, FORMAT];

/// The format of the index's file. A file of another one is thrown away and made again from the log.
pub const FORMAT: u8 = 3;

const HEAD: usize = 512;
const OURS: usize = 32;
const THEIRS: usize = HEAD - OURS;
/// Where redb's own head says, in one bit, which of its two commits is the one that counts (its design.md, "god byte").
/// The byte's other bits change seldom.
const COMMIT: usize = 9;

/// A block of redb's file: its group, its place in the group, and where it lies. Block 0 is in the heads.
fn place(block: u64) -> (u64, usize, u64) {
    let (group, i) = ((block - 1) / GROUP, (block - 1) % GROUP);
    (group, i as usize, sums_at(group) + BLOCK as u64 * (1 + i))
}

fn sums_at(group: u64) -> u64 {
    BLOCK as u64 * (2 + group * (GROUP + 1))
}

fn sum(block: u64, bytes: &[u8]) -> u32 {
    let mut h = crc32fast::Hasher::new();
    h.update(&block.to_le_bytes());
    h.update(bytes);
    // 0 means never written, and one flipped bit must not make a sum into it
    match h.finalize() {
        c if c.count_ones() < 2 => !c,
        c => c,
    }
}

fn le(b: &[u8]) -> u64 {
    b.iter().rev().fold(0, |n, x| n << 8 | u64::from(*x))
}

/// While it is set, `Blocks` leaves the file as it is. Without the feature `check` there is nothing here.
#[derive(Clone, Default)]
pub(super) struct Leave(#[cfg(feature = "check")] std::sync::Arc<std::sync::atomic::AtomicBool>);

impl Leave {
    #[cfg(feature = "check")]
    pub(super) fn set(&self, leave: bool) {
        self.0.store(leave, std::sync::atomic::Ordering::SeqCst);
    }
    pub(super) fn is_set(&self) -> bool {
        #[cfg(feature = "check")]
        if self.0.load(std::sync::atomic::Ordering::SeqCst) {
            return true;
        }
        false
    }
}

struct Group {
    sums: Box<[u8; BLOCK]>,
    changed: bool,
    /// What it is in the sum of the sums that the newest head has.
    part: u32,
    /// Its sums have room in the file.
    has_room: bool,
}

/// What a group's sums are in the sum of the sums, which is all of these together by exclusive or. So a sync needs to know
/// only the groups that it changes. One that was never written is nothing.
fn part(group: u64, sums: &[u8; BLOCK]) -> u32 {
    if sums.iter().all(|b| *b == 0) {
        return 0;
    }
    let mut h = crc32fast::Hasher::new();
    h.update(&group.to_le_bytes());
    h.update(sums);
    h.finalize()
}

/// How many groups a file of redb's of this length has.
fn groups_of(len: u64) -> u64 {
    (len / BLOCK as u64).saturating_sub(1).div_ceil(GROUP)
}

/// Where our file ends for one of redb's of this length: the two heads, all blocks but the first, and the sums of each group.
fn end_of(len: u64) -> u64 {
    BLOCK as u64 * (1 + (len / BLOCK as u64).max(1) + groups_of(len))
}

impl Group {
    fn get(&self, i: usize) -> u32 {
        le(&self.sums[i * 4..i * 4 + 4]) as u32
    }
    fn set(&mut self, i: usize, sum: u32) {
        self.sums[i * 4..i * 4 + 4].copy_from_slice(&sum.to_le_bytes());
        self.changed = true;
    }
}

struct State {
    /// The length of redb's file.
    len: u64,
    sequence: u64,
    head: [u8; THEIRS],
    /// The sums read so far: 4 KB of memory for 4 MB of the index.
    groups: BTreeMap<u64, Group>,
    changed: bool,
    spoiled: bool,
    /// redb's commit in the newest safe head.
    commit: u8,
    /// The sum of the sums, as far as it is synced or about to be.
    all: u32,
}

/// redb's storage over one file of the file layer.
pub(super) struct Blocks<F: File> {
    file: F,
    name: &'static str,
    state: Mutex<State>,
    /// Held for a whole sync, before `state`. Blocks are read while the disk syncs, so `state` is free then.
    syncing: Mutex<()>,
    leave: Leave,
    /// redb opens a file that was there, and nobody knows yet whether it is of use. Until [`Blocks::accept`] nothing in it changes,
    /// whatever redb asks and whatever is found: redb's head is kept in memory, and a sync says that it was done.
    looking: AtomicBool,
}

/// What redb is given: whoever opens the file keeps the other half, to accept it.
pub(super) struct Backend<F: File>(pub(super) Arc<Blocks<F>>);

impl<F: File> fmt::Debug for Backend<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0.name)
    }
}

impl<F: File> Blocks<F> {
    /// Take the newest whole head. An empty file is a new one; a file with no whole head is damaged.
    /// `distrust`: the volume does not promise to keep a sync. Then all sums must be those of the head, see above.
    /// What was there is only looked at until it is accepted.
    pub(super) fn open(file: F, name: &'static str, leave: Leave, distrust: bool) -> Result<Self> {
        let mut looking = false;
        let mut state = State {
            len: 0,
            sequence: 0,
            head: [0; THEIRS],
            groups: BTreeMap::new(),
            changed: false,
            spoiled: false,
            commit: 0,
            all: 0,
        };
        if file.size()? > 0 {
            looking = true;
            // a process may have died between a head's write and its sync
            file.sync()?;
            let mut heads = [[0; HEAD]; 2];
            for (slot, b) in heads.iter_mut().enumerate() {
                file.read_at(b, (slot * BLOCK) as u64)?;
                let sequence = le(&b[8..16]);
                if b[..8] == MAGIC[..] && head_sum(b) == le(&b[24..28]) as u32 && sequence > state.sequence {
                    state.sequence = sequence;
                    state.len = le(&b[16..24]);
                    state.all = le(&b[28..32]) as u32;
                    state.head.copy_from_slice(&b[OURS..]);
                    state.commit = state.head[COMMIT];
                }
            }
            if state.sequence == 0 {
                return Err(Error::Damaged { file: name.into(), at: 0 });
            }
            if distrust {
                let mut all = 0;
                for group in 0..groups_of(state.len) {
                    let mut sums = [0; BLOCK];
                    file.read_at(&mut sums, sums_at(group))?;
                    all ^= part(group, &sums);
                }
                if all != state.all {
                    return Err(Error::Damaged { file: name.into(), at: sums_at(0) });
                }
            }
            if heads[0] != heads[1] {
                // The next sync, which is that of `accept`, then writes both. The complement is no value that redb's byte 9 ever has by
                // then: it uses the low bits only (which commit counts, repair, two phases), and changes no more than those
                (state.changed, state.commit) = (true, !state.commit);
            }
        }
        let looking = AtomicBool::new(looking);
        Ok(Blocks { file, name, state: Mutex::new(state), syncing: Mutex::new(()), leave, looking })
    }

    /// The file is of use. What redb changed in its head while it opened is written now, and both heads are made the same. If that
    /// fails the file is of no use, and still nothing is thrown away here.
    pub(super) fn accept(&self) -> Result<()> {
        self.sync_now()?;
        self.looking.store(false, SeqCst);
        Ok(())
    }

    fn is_looking(&self) -> bool {
        self.looking.load(SeqCst)
    }

    fn state(&self) -> Result<MutexGuard<'_, State>> {
        let s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if s.spoiled {
            return Err(Error::Stopped);
        }
        Ok(s)
    }

    /// The same for a change. redb takes this error well where it only wants room for what it reads: it keeps
    /// the page that it could not write, and the read goes on.
    ///
    /// No test fails if `set_len` and `sync` do not ask this, for each time a refused `write` came before them. They ask
    /// so that the file stays as it is in whatever order a later redb calls them: do not take it out as dead.
    fn to_change(&self) -> Result<MutexGuard<'_, State>> {
        let s = self.state()?;
        if self.leave.is_set() {
            return Err(Error::Invalid("the index's file is to be left as it is"));
        }
        Ok(s)
    }

    /// Nothing in this file is to be trusted again: the next open finds it empty and begins a new one. Where it is to
    /// be left, the next open finds it as it is, and whoever reads the damage then empties it. The same while it is only looked at.
    fn spoil(&self, s: &mut State) {
        s.spoiled = true;
        if self.leave.is_set() || self.is_looking() {
            return;
        }
        let _ = self.file.truncate(0);
        let _ = self.file.sync();
    }

    fn group<'a>(&self, s: &'a mut State, group: u64) -> Result<&'a mut Group> {
        use std::collections::btree_map::Entry;
        Ok(match s.groups.entry(group) {
            Entry::Occupied(e) => e.into_mut(),
            Entry::Vacant(e) => {
                let mut sums = Box::new([0; BLOCK]);
                self.file.read_at(&mut sums[..], sums_at(group))?;
                let part = part(group, &sums);
                // if that is 0 by chance the same bytes are written there once more
                e.insert(Group { sums, changed: false, part, has_room: part != 0 })
            }
        })
    }

    /// Read one whole block and check it.
    fn read_block(&self, s: &mut State, block: u64, out: &mut [u8]) -> Result<()> {
        let (group, i, at) = place(block);
        let want = self.group(s, group)?.get(i);
        let n = self.file.read_at(out, at)?;
        if n != BLOCK || want != sum(block, out) {
            self.spoil(s);
            return Err(Error::Damaged { file: self.name.into(), at });
        }
        Ok(())
    }

    fn read(&self, mut offset: u64, mut out: &mut [u8]) -> Result<()> {
        let s = &mut *self.state()?;
        if offset.checked_add(out.len() as u64).is_none_or(|end| end > s.len) {
            return Err(Error::Io(io::ErrorKind::UnexpectedEof.into()));
        }
        while !out.is_empty() {
            let (block, from) = (offset / BLOCK as u64, (offset % BLOCK as u64) as usize);
            let n = out.len().min(BLOCK - from);
            let (now, rest) = out.split_at_mut(n);
            if block == 0 {
                for (o, b) in now.iter_mut().zip(s.head.iter().chain(std::iter::repeat(&0)).skip(from)) {
                    *o = *b;
                }
            } else if n == BLOCK {
                self.read_block(s, block, now)?;
            } else {
                let mut b = [0; BLOCK];
                self.read_block(s, block, &mut b)?;
                now.copy_from_slice(&b[from..from + n]);
            }
            offset += n as u64;
            out = rest;
        }
        Ok(())
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<()> {
        let s = &mut *self.to_change()?;
        if offset.checked_add(data.len() as u64).is_none_or(|end| end > s.len) {
            return Err(Error::Invalid("the index's engine wrote past its file"));
        }
        if offset < BLOCK as u64 {
            let from = offset as usize;
            let Some(head) = s.head.get_mut(from..from + data.len()) else {
                return Err(Error::Invalid("the index's engine has a longer head than expected"));
            };
            head.copy_from_slice(data);
            s.changed = true;
            return Ok(());
        }
        // redb writes whole pages of this size, and only its head in place
        if !offset.is_multiple_of(BLOCK as u64) || !data.len().is_multiple_of(BLOCK) {
            return Err(Error::Invalid("the index's engine wrote a part of a block"));
        }
        if self.is_looking() {
            return Err(Error::Invalid("the index's engine wrote a block before its file was accepted"));
        }
        for (block, bytes) in (offset / BLOCK as u64..).zip(data.chunks_exact(BLOCK)) {
            let (group, i, at) = place(block);
            let g = self.group(s, group)?;
            if !g.has_room {
                // Before its first block. A sync writes the sums of all changed groups before the head: if one of them found no
                // room then, those before it would no longer be the ones that the head knows
                self.file.write_at(&g.sums[..], sums_at(group))?;
                g.has_room = true;
            }
            g.set(i, sum(block, bytes));
            s.changed = true;
            self.file.write_at(bytes, at)?;
        }
        Ok(())
    }

    /// The file itself grows when a block is written. When redb's file gets shorter, ours does, in the sync.
    fn set_len(&self, len: u64) -> Result<()> {
        let mut state = self.to_change()?;
        let s = &mut *state;
        if len == s.len {
            return Ok(());
        }
        if self.is_looking() {
            return Err(Error::Invalid("the index's engine set a length before its file was accepted"));
        }
        if !len.is_multiple_of(BLOCK as u64) {
            return Err(Error::Invalid("the index's engine set a length that is not whole blocks"));
        }
        if len < s.len {
            // those that go are no longer in the sum of the sums
            for group in groups_of(len)..groups_of(s.len) {
                s.all ^= std::mem::take(&mut self.group(s, group)?.part);
            }
            // sums of blocks that are gone may stay: a block is written again before it is read
            s.groups.retain(|g, _| *g < groups_of(len));
        }
        s.changed = true;
        let was = std::mem::replace(&mut s.len, len);
        drop(state);
        // redb does this after the last sync of a commit, and a process may end before the next one: the head goes first, for
        // a file that is shorter than it says has not the sums that it knows
        match len < was {
            true => self.sync_now(),
            false => Ok(()),
        }
    }

    fn sync(&self) -> Result<()> {
        match self.is_looking() {
            true => self.to_change().map(drop),
            false => self.sync_now(),
        }
    }

    fn sync_now(&self) -> Result<()> {
        // one at a time: the next head goes where the last safe one is
        let _syncing = self.syncing.lock().unwrap_or_else(PoisonError::into_inner);
        let mut state = self.to_change()?;
        let s = &mut *state;
        if !s.changed {
            return Ok(());
        }
        for (group, g) in s.groups.iter_mut().filter(|(_, g)| g.changed) {
            self.file.write_at(&g.sums[..], sums_at(*group))?;
            g.changed = false;
            let now = part(*group, &g.sums);
            s.all ^= std::mem::replace(&mut g.part, now) ^ now;
        }
        s.sequence += 1;
        let mut b = [0; HEAD];
        b[..8].copy_from_slice(&MAGIC);
        b[8..16].copy_from_slice(&s.sequence.to_le_bytes());
        b[16..24].copy_from_slice(&s.len.to_le_bytes());
        b[28..32].copy_from_slice(&s.all.to_le_bytes());
        b[OURS..].copy_from_slice(&s.head);
        let c = head_sum(&b);
        b[24..28].copy_from_slice(&c.to_le_bytes());
        let (slot, commit) = (s.sequence % 2, s.head[COMMIT]);
        self.file.write_at(&b, slot * BLOCK as u64)?;
        s.changed = false;
        drop(state);
        self.sync_file()?;
        // a reader may have found damage meanwhile, and emptied the file
        let mut state = self.state()?;
        if std::mem::replace(&mut state.commit, commit) != commit {
            self.file.write_at(&b, (1 - slot) * BLOCK as u64)?;
            drop(state);
            self.sync_file()?;
            // the same once more
            state = self.state()?;
        }
        // What is behind the end is no part of the sum of the sums, and must not be read as sums when redb's file grows again. If a
        // process ended before this, the next sync does it, and redb syncs its own head in an open before it sets a length
        if self.file.size()? > end_of(state.len) {
            self.file.truncate(end_of(state.len))?;
        }
        Ok(())
    }

    /// Without holding `state`, so that blocks are read meanwhile.
    fn sync_file(&self) -> Result<()> {
        let synced = self.file.sync();
        if synced.is_err() {
            self.spoil(&mut *self.state()?);
        }
        synced
    }
}

fn head_sum(b: &[u8; HEAD]) -> u32 {
    let mut h = crc32fast::Hasher::new();
    h.update(&b[..24]);
    h.update(&b[28..]);
    h.finalize()
}

/// This crate's error, carried through redb. `in_redb` takes it out again.
fn carry(e: Error) -> io::Error {
    match e {
        Error::Io(e) => e,
        e => io::Error::other(e),
    }
}

impl<F: File> redb::StorageBackend for Backend<F> {
    fn len(&self) -> io::Result<u64> {
        self.0.state().map(|s| s.len).map_err(carry)
    }
    fn read(&self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        self.0.read(offset, out).map_err(carry)
    }
    fn set_len(&self, len: u64) -> io::Result<()> {
        self.0.set_len(len).map_err(carry)
    }
    fn sync_data(&self) -> io::Result<()> {
        self.0.sync().map_err(carry)
    }
    fn write(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.0.write(offset, data).map_err(carry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        files::Files,
        sim::{Rng, SimFiles},
    };
    use std::sync::atomic::AtomicU32;

    /// The power goes between a sync and the second copy of its head. The open makes the second copy itself: redb happens to
    /// sync its own head before it writes a block, so no test over redb sees whether it does.
    #[test]
    fn an_open_makes_both_heads_the_same() {
        let files = SimFiles::new();
        let open = |files: &SimFiles| {
            Blocks::open(files.open("index", true).unwrap().unwrap(), "index", Leave::default(), false).unwrap()
        };
        let blocks = open(&files);
        blocks.set_len(4 * BLOCK as u64).unwrap();
        for commit in [0, 1, 0, 1] {
            blocks.write(BLOCK as u64, &[commit; BLOCK]).unwrap();
            blocks.write(COMMIT as u64, &[commit]).unwrap();
            blocks.sync().unwrap();
        }
        let (record, mut differ) = (files.record(), 0);
        let heads = |files: &SimFiles| {
            let b = files.disk().0["index"].clone();
            [0, 1].map(|slot| b.get(slot * BLOCK..slot * BLOCK + HEAD).map(<[u8]>::to_vec))
        };
        for after in 0..=record.len() {
            let files = SimFiles::from_disk(record.disk(after, 1, &mut Rng(1)), false);
            if files.disk().0.get("index").is_none_or(|b| b.is_empty()) {
                continue;
            }
            let [a, b] = heads(&files);
            // before the first sync there is none
            if a == b || [&a, &b].iter().all(|h| h.as_ref().is_none_or(|h| h[..8] != MAGIC)) {
                continue;
            }
            differ += 1;
            open(&files).accept().unwrap();
            let [a, b] = heads(&files);
            assert!(a == b, "after {after}");
        }
        assert!(differ > 5, "{differ}");
    }

    fn open(files: &SimFiles) -> Blocks<<SimFiles as Files>::File> {
        Blocks::open(files.open("index", true).unwrap().unwrap(), "index", Leave::default(), false).unwrap()
    }

    /// What redb 4.6.0 never does, and another one may: it is refused, and nothing in the file or the state changes.
    #[test]
    fn what_an_engine_must_not_ask_is_refused() {
        const B: u64 = BLOCK as u64;
        let files = SimFiles::new();
        let blocks = open(&files);
        blocks.set_len(4 * B).unwrap();
        blocks.write(B, &[1; BLOCK]).unwrap();
        blocks.write(0, &[2; 320]).unwrap();
        blocks.sync().unwrap();
        let (before, operations) = (files.disk(), files.operations());
        let refused = |r: Result<()>, why: &str| assert!(matches!(r, Err(Error::Invalid(w)) if w == why), "{why}");
        for (at, len) in [(4 * B, BLOCK), (3 * B, 2 * BLOCK), (u64::MAX - 1, 8)] {
            refused(blocks.write(at, &vec![3; len]), "the index's engine wrote past its file");
        }
        for (at, len) in [(0, THEIRS + 1), (400, 100), (4000, 200)] {
            refused(blocks.write(at, &vec![3; len]), "the index's engine has a longer head than expected");
        }
        for (at, len) in [(B + 8, BLOCK), (B, 100), (B, BLOCK + 8)] {
            refused(blocks.write(at, &vec![3; len]), "the index's engine wrote a part of a block");
        }
        refused(blocks.set_len(4 * B + 8), "the index's engine set a length that is not whole blocks");
        // the length it has already is no change
        blocks.set_len(4 * B).unwrap();
        blocks.sync().unwrap();
        assert!(files.disk() == before && files.operations() == operations);

        let again = open(&files);
        refused(again.set_len(8 * B), "the index's engine set a length before its file was accepted");
        refused(again.write(B, &[3; BLOCK]), "the index's engine wrote a block before its file was accepted");
        // nothing is asked for by this
        again.set_len(4 * B).unwrap();
        assert!(files.disk() == before);
        again.accept().unwrap();
        let mut b = [0; BLOCK];
        again.read(B, &mut b).unwrap();
        assert!(b == [1; BLOCK] && again.state().unwrap().len == 4 * B);
    }

    /// A part of a block, and one that goes over its end: what was written there, and the whole block is checked for it.
    #[test]
    fn a_part_of_a_block_is_checked_too() {
        const B: u64 = BLOCK as u64;
        let files = SimFiles::new();
        let blocks = open(&files);
        blocks.set_len(4 * B).unwrap();
        let written: Vec<u8> = (0..2 * BLOCK).map(|i| (i / 7) as u8).collect();
        blocks.write(B, &written).unwrap();
        for (from, len) in [(0, 1), (10, 100), (4000, 96), (4000, 97), (4000, 192), (100, BLOCK), (5, 2 * BLOCK - 5)] {
            let mut b = vec![0; len];
            blocks.read(B + from as u64, &mut b).unwrap();
            assert!(b == written[from..from + len], "{len} from {from}");
        }
        // a wrong bit in the same block, and not in what is asked for
        assert!(files.damage("index", place(1).2 + 3000, 1));
        let asked = blocks.read(B + 10, &mut [0; 100]);
        assert!(matches!(asked, Err(Error::Damaged { at, .. }) if at == place(1).2), "{asked:?}");
    }

    /// A block whose checksum is 0, or one bit away from it: its sum says all the same that it was written, and one wrong bit in the sum does
    /// not make it into "never written".
    #[test]
    fn no_block_has_a_sum_that_says_never_written() {
        // The last four bytes that give a block this checksum. It is linear in them, so each of its bits is asked for by itself.
        let with = |block: u64, want: u32| {
            let crc = |last: u32| {
                let mut h = crc32fast::Hasher::new();
                h.update(&block.to_le_bytes());
                h.update(&[5; BLOCK - 4]);
                h.update(&last.to_le_bytes());
                h.finalize()
            };
            let (none, mut rows) = (crc(0), vec![]);
            for i in 0..32 {
                let (mut gives, mut by) = (crc(1 << i) ^ none, 1u32 << i);
                for (g, b) in &rows {
                    if gives & (1 << u32::ilog2(*g)) != 0 {
                        (gives, by) = (gives ^ g, by ^ b);
                    }
                }
                rows.push((gives, by));
            }
            let (mut left, mut last) = (want ^ none, 0);
            for (g, b) in &rows {
                if left & (1 << u32::ilog2(*g)) != 0 {
                    (left, last) = (left ^ g, last ^ b);
                }
            }
            assert_eq!(crc(last), want);
            [&[5; BLOCK - 4][..], &last.to_le_bytes()].concat()
        };
        let files = SimFiles::new();
        let blocks = open(&files);
        blocks.set_len(40 * BLOCK as u64).unwrap();
        for (block, want) in (1..).zip([0].into_iter().chain((0..32).map(|bit| 1 << bit))) {
            let b = with(block, want);
            assert!(sum(block, &b).count_ones() > 1, "{want:#x}");
            blocks.write(block * BLOCK as u64, &b).unwrap();
            let mut read = vec![0; BLOCK];
            blocks.read(block * BLOCK as u64, &mut read).unwrap();
            assert!(read == b);
        }
        // one that has two bits is as it is
        assert_eq!(sum(1, &with(1, 3)), 3);
    }

    type Hook = Arc<Mutex<Option<Box<dyn Fn(u32) + Send>>>>;

    /// Calls the hook in each sync, with how many there were.
    struct Hooked(<SimFiles as Files>::File, Hook, AtomicU32);

    impl File for Hooked {
        fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
            self.0.read_at(buf, at)
        }
        fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
            self.0.write_at(buf, at)
        }
        fn sync(&self) -> Result<()> {
            let n = self.2.fetch_add(1, SeqCst) + 1;
            // a sync within the hook finds it taken
            if let Some(hook) = self.1.try_lock().ok().as_deref().and_then(Option::as_ref) {
                hook(n);
            }
            self.0.sync()
        }
        fn truncate(&self, len: u64) -> Result<()> {
            self.0.truncate(len)
        }
        fn size(&self) -> Result<u64> {
            self.0.size()
        }
    }

    /// A reader finds damage during either sync of redb's next commit, and empties the file. Then it was not made safe. redb
    /// happens to ask for something more afterwards, so no test over redb sees whether this says so.
    #[test]
    fn damage_during_either_sync_fails_it() {
        for which in 1..=2 {
            let files = SimFiles::new();
            let hook = Hook::default();
            let file = Hooked(files.open("index", true).unwrap().unwrap(), hook.clone(), AtomicU32::new(0));
            let blocks = Arc::new(Blocks::open(file, "index", Leave::default(), false).unwrap());
            blocks.set_len(4 * BLOCK as u64).unwrap();
            blocks.write(BLOCK as u64, &[1; BLOCK]).unwrap();
            blocks.write(COMMIT as u64, &[1]).unwrap();
            let reader = Arc::downgrade(&blocks);
            *hook.lock().unwrap() = Some(Box::new(move |n| {
                if let (true, Some(b)) = (n == which, reader.upgrade()) {
                    b.spoil(&mut b.state.lock().unwrap());
                }
            }));
            assert!(matches!(blocks.sync(), Err(Error::Stopped)), "sync {which}");
            assert!(blocks.file.2.load(SeqCst) > which);
        }
    }
}
