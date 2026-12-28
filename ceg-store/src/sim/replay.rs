//! From a record to the disks a power cut can leave.
use super::{folder_of, put, Disk, Op};
use std::{collections::BTreeMap, sync::Arc};

/// Numbers that look random and are the same in every run (splitmix64).
#[derive(Clone, Debug)]
pub struct Rng(pub u64);

impl Rng {
    /// The next number.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A number below `n`; 0 when `n` is 0.
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

/// Everything that was done to a disk, in order.
#[derive(Clone, Debug)]
pub struct Record {
    pub(super) start: Arc<Disk>,
    pub(super) ops: Vec<Op>,
    /// A name is safe when its file was synced.
    pub(super) by_file: bool,
}

impl Record {
    /// How many operations it has.
    pub fn len(&self) -> usize {
        self.ops.len()
    }

    /// Has nothing been done?
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    /// Go through it from the start. `seed` decides what a failed sync loses.
    pub fn replay(&self, seed: u64) -> Replay<'_> {
        let mut r = Replay {
            ops: &self.ops,
            by_file: self.by_file,
            done: 0,
            files: BTreeMap::new(),
            folders: BTreeMap::new(),
            rng: Rng(seed),
        };
        for (i, (name, content)) in self.start.0.iter().enumerate() {
            r.files.insert(i, Content { safe: content.clone(), waiting: vec![] });
            let folder = r.folders.entry(folder_of(name).to_owned()).or_default();
            folder.safe.insert(name.as_str().into(), i);
        }
        r
    }

    /// One disk that a cut after the first `after` operations can leave: see [`Replay::disk`].
    pub fn disk(&self, after: usize, variant: u64, rng: &mut Rng) -> Disk {
        let mut r = self.replay(rng.next());
        while r.done() < after && r.step() {}
        r.disk(variant, rng)
    }

    /// Could this fault happen at this operation? What the harness tries.
    pub(super) fn can(&self, at: usize, fault: super::Fault) -> bool {
        use super::Fault::*;
        match self.ops.get(at) {
            Some(Op::Write { .. }) => fault != Sync,
            Some(Op::Make { .. }) => fault == Full,
            Some(Op::Sync { .. } | Op::SyncFolder { .. }) => fault == Sync,
            _ => false,
        }
    }
}

struct Content {
    safe: Arc<Vec<u8>>,
    /// Operations a power cut can take, by their place in the record.
    waiting: Vec<usize>,
}

#[derive(Default)]
struct Folder {
    safe: BTreeMap<Arc<str>, usize>,
    /// Entries made (the file) and deleted (`None`).
    waiting: Vec<(Arc<str>, Option<usize>)>,
}

/// A record on its way from one operation to the next.
pub struct Replay<'a> {
    ops: &'a [Op],
    by_file: bool,
    done: usize,
    files: BTreeMap<usize, Content>,
    folders: BTreeMap<String, Folder>,
    rng: Rng,
}

impl Folder {
    /// This file's entry is safe now, and with it what was done to its name before.
    fn name_is_safe(&mut self, file: usize) {
        let Some(made) = self.waiting.iter().position(|w| w.1 == Some(file)) else { return };
        let name = self.waiting[made].0.clone();
        self.safe.insert(name.clone(), file);
        let mut n = 0;
        self.waiting.retain(|w| {
            n += 1;
            n > made + 1 || w.0 != name
        });
    }
}

fn entry(names: &mut BTreeMap<Arc<str>, usize>, (name, file): &(Arc<str>, Option<usize>)) {
    match file {
        Some(file) => names.insert(name.clone(), *file),
        None => names.remove(name),
    };
}

/// All of an operation.
fn apply(image: &mut Vec<u8>, op: &Op) {
    match op {
        Op::Write { at, bytes, .. } => put(image, *at, bytes),
        Op::Truncate { len, .. } => image.resize(*len, 0),
        _ => {}
    }
}

/// A torn write: its first part, any of its sectors, or all but one: what only a checksum of all of it sees.
fn tear(image: &mut Vec<u8>, op: &Op, rng: &mut Rng) {
    let Op::Write { at: from, bytes, .. } = op else { return apply(image, op) };
    let to = from + bytes.len();
    let somewhere = from + rng.below(bytes.len() as u64) as usize / 512 * 512;
    let how = rng.below(4);
    // the file may be as long as if all of it had come
    if image.len() < to && rng.below(4) > 0 {
        image.resize(to, 0);
    }
    let mut p = *from;
    while p < to {
        let q = ((p / 512 + 1) * 512).min(to);
        let arrives = match how {
            0 | 1 => q <= somewhere,
            2 => rng.below(2) == 0,
            _ => !(p..q).contains(&somewhere),
        };
        if arrives {
            put(image, p, &bytes[p - from..q - from]);
        }
        p = q;
    }
}

/// Each of these is there, torn or missing.
fn some(image: &mut Vec<u8>, ops: &[Op], waiting: &[usize], rng: &mut Rng) {
    for i in waiting {
        match rng.below(4) {
            0 | 1 => apply(image, &ops[*i]),
            2 => tear(image, &ops[*i], rng),
            _ => {}
        }
    }
}

impl Replay<'_> {
    /// How many operations are done.
    pub fn done(&self) -> usize {
        self.done
    }

    /// Do the next operation. False: there is none.
    pub fn step(&mut self) -> bool {
        let Some(op) = self.ops.get(self.done) else { return false };
        match op {
            Op::Make { name, file } => {
                self.files.insert(*file, Content { safe: Default::default(), waiting: vec![] });
                let folder = self.folders.entry(folder_of(name).to_owned()).or_default();
                folder.waiting.push((name.clone(), Some(*file)));
            }
            Op::Delete { name } => {
                self.folders.entry(folder_of(name).to_owned()).or_default().waiting.push((name.clone(), None));
            }
            Op::SyncFolder { folder } => {
                let folder = self.folders.entry(folder.to_string()).or_default();
                for w in std::mem::take(&mut folder.waiting) {
                    entry(&mut folder.safe, &w);
                }
            }
            Op::Write { file, .. } | Op::Truncate { file, .. } => {
                if let Some(c) = self.files.get_mut(file) {
                    c.waiting.push(self.done);
                }
            }
            Op::Sync { file } | Op::SyncFailed { file } => {
                let lost = matches!(op, Op::SyncFailed { .. });
                if self.by_file && !lost {
                    self.folders.values_mut().for_each(|f| f.name_is_safe(*file));
                }
                if let Some(c) = self.files.get_mut(file).filter(|c| !c.waiting.is_empty()) {
                    let waiting = std::mem::take(&mut c.waiting);
                    let image = Arc::make_mut(&mut c.safe);
                    match lost {
                        false => waiting.iter().for_each(|i| apply(image, &self.ops[*i])),
                        // half the time none of it ever arrives
                        true if self.rng.below(2) == 0 => {}
                        true => some(image, self.ops, &waiting, &mut self.rng),
                    }
                }
            }
            Op::Nothing => {}
        }
        self.done += 1;
        true
    }

    /// A disk that a power cut now can leave. Variant 0 has nothing that was not safe, 1 has all of it, and
    /// every other one a mix that `rng` draws.
    pub fn disk(&self, variant: u64, rng: &mut Rng) -> Disk {
        let mut disk = Disk::default();
        for folder in self.folders.values() {
            let mut names = folder.safe.clone();
            for w in &folder.waiting {
                if variant == 1 || variant > 1 && rng.below(2) == 0 {
                    entry(&mut names, w);
                }
            }
            for (name, file) in names {
                let Some(c) = self.files.get(&file) else { continue };
                let mut image = c.safe.clone();
                if variant > 0 && !c.waiting.is_empty() {
                    let image = Arc::make_mut(&mut image);
                    match variant {
                        1 => c.waiting.iter().for_each(|i| apply(image, &self.ops[*i])),
                        _ => some(image, self.ops, &c.waiting, rng),
                    }
                }
                disk.0.insert(name.to_string(), image);
            }
        }
        disk
    }
}
