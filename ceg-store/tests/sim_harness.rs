//! The harness is tried on a small store: it must find nothing in the right one, and each planted mistake.
use ceg_store::{
    files::{File, Files},
    sim::{
        harness::{
            faults, flipped_bits, power_cuts, power_cuts_on, Change, Found, Ledger, Plan, Report, Seen, Subject,
        },
        SimFile, SimFiles,
    },
    Error, Result,
};
use std::collections::BTreeMap;

/// What is wrong with the small store.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Mistake {
    Right,
    /// A commit is confirmed without a sync.
    NoSync,
    /// A commit is two writes, and nothing says that the first is not all of it.
    TwoWrites,
    /// The checksums are not looked at.
    NoChecksum,
    /// A record that is not sound is passed over at open, and nothing is synced before the next commit.
    PassesOver,
    /// An erasure has no record: the text is overwritten and that is all.
    ErasesWithoutRecord,
    /// An erasure is confirmed before any of it is synced.
    ErasesUnsynced,
    /// An erasure is only a record: the text stays.
    LeavesText,
    /// An erasure that was interrupted is not finished at open.
    DoesNotFinish,
    /// What follows the last whole commit is not cut off at open.
    LeavesTheEnd,
    /// The index is written before the log.
    IndexFirst,
    /// A log with half a commit at its end is refused.
    Refuses,
    /// The same, with a panic.
    Panics,
    /// Opening writes the log anew, in place.
    WritesAnew,
    /// The error of a sync is not looked at.
    IgnoresSync,
    /// The error of a write is not looked at.
    IgnoresWrite,
    /// A file of its own is only deleted, not overwritten first.
    OnlyDeletes,
}
use Mistake::*;

const PUT: u8 = 1;
const ERASE: u8 = 2;
const DELETE: u8 = 3;
const HEAD: usize = 16;

/// `magic, kind, last, name's length, value's length u32, value's crc u32, head's crc u32`, name, value.
/// A put, an erasure and a deletion all make the name's earlier value go: it is overwritten with zeros after
/// the record is safe, and again at open where that was interrupted. One name's value is in a file of its own.
struct Small {
    log: SimFile,
    index: SimFile,
    len: u64,
    /// Where each value is, and its checksum. `None`: erased.
    at: BTreeMap<Vec<u8>, Option<Place>>,
    /// Names the index says there are.
    listed: u32,
    mistake: Mistake,
    /// The commit that runs takes something away.
    erases: bool,
}

type Place = (u64, usize, [u8; 4]);

struct Rec {
    kind: u8,
    name: Vec<u8>,
    value: Place,
    sound: bool,
}

fn sum(parts: &[&[u8]]) -> [u8; 4] {
    let mut h = crc32fast::Hasher::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().to_le_bytes()
}

fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

fn encode(out: &mut Vec<u8>, kind: u8, last: bool, name: &[u8], value: &[u8]) {
    let from = out.len();
    out.extend([0xC5, kind, u8::from(last), name.len() as u8]);
    out.extend((value.len() as u32).to_le_bytes());
    out.extend(sum(&[value]));
    let head = sum(&[&out[from..], name]);
    out.extend(head);
    out.extend(name);
    out.extend(value);
}

fn all_of(f: &SimFile) -> Result<Vec<u8>> {
    let mut b = vec![0; f.size()? as usize];
    let n = f.read_at(&mut b, 0)?;
    b.truncate(n);
    Ok(b)
}

impl Small {
    fn open(files: &SimFiles, mistake: Mistake) -> Result<Small> {
        let log = files.open("log/a", true)?.unwrap();
        let index = files.open("index", true)?.unwrap();
        let b = all_of(&log)?;
        let (mut commits, mut commit, mut whole, mut p) = (vec![], vec![], 0, 0);
        while p < b.len() {
            let ok = (|| {
                let h = b.get(p..p + HEAD)?;
                let (name, value) = (p + HEAD, u32_at(h, 4) as usize);
                let from = name + h[3] as usize;
                let to = from.checked_add(value)?;
                let (name, body) = (b.get(name..from)?, b.get(from..to)?);
                let sound = mistake == NoChecksum || sum(&[body]) == h[8..12];
                let head = h[0] == 0xC5 && (mistake == NoChecksum || sum(&[&h[..12], name]) == h[12..16]);
                head.then(|| {
                    (
                        Rec {
                            kind: h[1],
                            name: name.to_vec(),
                            value: (from as u64, value, [h[8], h[9], h[10], h[11]]),
                            sound,
                        },
                        h[2] == 1,
                        to,
                    )
                })
            })();
            let Some((r, last, to)) = ok else {
                if mistake == PassesOver {
                    // look for the next one
                    p += 1;
                    continue;
                }
                break;
            };
            p = to;
            commit.push(r);
            if last || mistake == TwoWrites {
                commits.push(std::mem::take(&mut commit));
                whole = p;
            }
        }
        // values that later records made go: they are zeros, or shall be
        let end = commits.iter().map(Vec::len).sum::<usize>();
        let goes = |i: usize, name: &[u8]| commits.iter().flatten().skip(i + 1).any(|r| r.name == name);
        let mut gone = vec![];
        let mut sound = vec![];
        for (i, r) in commits.iter().flatten().enumerate() {
            if goes(i, &r.name) {
                gone.push(r.value);
                sound.push(true);
            } else {
                sound.push(r.sound);
            }
        }
        // the last commit counts only whole
        if let Some(n) = commits.last().map(Vec::len) {
            if sound[end - n..].contains(&false) && mistake != PassesOver {
                let last = commits.pop().unwrap();
                whole = (last[0].value.0 as usize) - last[0].name.len() - HEAD;
                gone.clear();
                let flat: Vec<_> = commits.iter().flatten().collect();
                for (i, r) in flat.iter().enumerate() {
                    if flat[i + 1..].iter().any(|x| x.name == r.name) {
                        gone.push(r.value);
                    }
                }
            }
        }
        let len = b.len();
        if whole < len {
            match mistake {
                Refuses => return Err(Error::Damaged { file: "log/a".into(), at: whole as u64 }),
                Panics => panic!("half a commit"),
                LeavesTheEnd | PassesOver => {}
                _ => {
                    log.truncate(whole as u64)?;
                    log.sync()?;
                }
            }
        }
        let mut s = Small { log, index, len: whole as u64, at: BTreeMap::new(), listed: 0, mistake, erases: false };
        if matches!(mistake, LeavesTheEnd | PassesOver) {
            s.len = len as u64;
        }
        for r in commits.iter().flatten() {
            match r.kind {
                PUT if r.sound => _ = s.at.insert(r.name.clone(), Some(r.value)),
                PUT => _ = s.at.remove(&r.name),
                ERASE => _ = s.at.insert(r.name.clone(), None),
                _ => _ = s.at.remove(&r.name),
            }
        }
        if mistake != DoesNotFinish && mistake != LeavesText {
            let left = |v: &&Place| b[v.0 as usize..][..v.1].iter().any(|x| *x != 0);
            let left: Vec<_> = gone.iter().filter(left).copied().collect();
            s.zero(&left)?;
        }
        if mistake == WritesAnew && s.len > 0 {
            s.log.truncate(0)?;
            let mut now = all_of(&s.log)?;
            now.extend(&b[..whole]);
            gone.iter().for_each(|v| now[v.0 as usize..][..v.1].fill(0));
            s.log.write_at(&now, 0)?;
            s.log.sync()?;
        }
        // the index: how many names there are, for which length of the log
        let i = all_of(&s.index)?;
        let good = i.len() == 16 && sum(&[&i[..12]]) == i[12..16];
        let covers = if good { u64::from_le_bytes(i[..8].try_into().unwrap()) } else { 0 };
        if good && (covers == s.len || mistake == IndexFirst) {
            s.listed = u32_at(&i, 8);
        } else {
            s.listed = s.at.len() as u32;
        }
        // the piece in a file of its own is there if its name is
        if files.open("bytes/piece", false)?.is_some() && !s.at.contains_key(&b"piece"[..]) {
            Small::drop_piece(files, mistake)?;
        }
        Ok(s)
    }

    fn drop_piece(files: &SimFiles, mistake: Mistake) -> Result<()> {
        if let (Some(f), true) = (files.open("bytes/piece", false)?, mistake != OnlyDeletes) {
            f.truncate(0)?;
            f.sync()?;
        }
        files.delete("bytes/piece")
    }

    fn sync(&self) -> Result<()> {
        if self.mistake == ErasesUnsynced && self.erases {
            return Ok(());
        }
        match (self.mistake, self.log.sync()) {
            (IgnoresSync, _) => Ok(()),
            (_, done) => done,
        }
    }

    fn zero(&mut self, gone: &[Place]) -> Result<()> {
        for (at, len, _) in gone {
            self.log.write_at(&vec![0; *len], *at)?;
        }
        if gone.is_empty() {
            return Ok(());
        }
        self.sync()
    }

    fn read(&self, (at, len, want): &Place) -> Result<Option<Vec<u8>>> {
        let mut b = vec![0; *len];
        self.log.read_at(&mut b, *at)?;
        Ok((self.mistake == NoChecksum || sum(&[&b]) == *want).then_some(b))
    }

    fn write_index(&self, covers: u64, names: u32) -> Result<()> {
        let mut b = covers.to_le_bytes().to_vec();
        b.extend(names.to_le_bytes());
        b.extend(sum(&[&b]));
        self.index.write_at(&b, 0)
    }

    fn commit(&mut self, changes: &[Change]) -> Result<()> {
        let (mut out, mut cut, mut gone) = (vec![], 0, vec![]);
        self.erases = !matches!(changes[0], Change::Put(..));
        let mut at = self.at.clone();
        for (i, c) in changes.iter().enumerate() {
            let (kind, name, value) = match c {
                Change::Put(n, v) => (PUT, n, &v[..]),
                Change::Erase(n) => (ERASE, n, &[][..]),
                Change::Delete(n) => (DELETE, n, &[][..]),
            };
            encode(&mut out, kind, i + 1 == changes.len(), name, value);
            let place = (self.len + (out.len() - value.len()) as u64, value.len(), sum(&[value]));
            let before = match kind {
                PUT => at.insert(name.clone(), Some(place)),
                ERASE => at.insert(name.clone(), None),
                _ => at.remove(name),
            };
            gone.extend(before.flatten());
            if i == 0 {
                cut = out.len();
            }
        }
        if self.mistake == ErasesWithoutRecord && self.erases {
            self.at = at;
            return self.zero(&gone);
        }
        let end = self.len + out.len() as u64;
        if self.mistake == IndexFirst {
            self.write_index(end, at.len() as u32)?;
            self.index.sync()?;
        }
        if self.mistake == TwoWrites {
            self.log.write_at(&out[..cut], self.len)?;
            self.log.write_at(&out[cut..], self.len + cut as u64)?;
        } else {
            match self.log.write_at(&out, self.len) {
                Err(_) if self.mistake == IgnoresWrite => {}
                done => done?,
            }
        }
        if !matches!(self.mistake, NoSync | PassesOver) {
            self.sync()?;
        }
        (self.len, self.at, self.listed) = (end, at, self.at.len() as u32);
        self.listed = self.at.len() as u32;
        if self.mistake != LeavesText {
            self.zero(&gone)?;
        }
        match self.mistake {
            IndexFirst => Ok(()),
            _ => self.write_index(self.len, self.listed),
        }
    }
}

struct Work(Mistake);

fn name(i: u64) -> Vec<u8> {
    format!("row-{i}").into_bytes()
}

/// A text of its own for each, of a few sectors.
fn value(i: u64) -> Vec<u8> {
    (0..20 + i * 13 % 90).flat_map(|k| format!("{i}:{:x} ", (i + 1) * (k + 7) * 0x9e37_79b9).into_bytes()).collect()
}

fn put(i: u64) -> Change {
    Change::Put(name(i), value(i))
}

impl Subject for Work {
    type Store = Small;

    fn open(&self, files: &SimFiles) -> Result<Small> {
        Small::open(files, self.0)
    }

    fn work(&self, files: &SimFiles, ledger: &Ledger) -> Result<()> {
        let mut s = Small::open(files, self.0)?;
        let commit = |s: &mut Small, changes: Vec<Change>| {
            ledger.begin(changes.clone());
            s.commit(&changes)?;
            ledger.confirm();
            Ok::<_, Error>(())
        };
        for i in 0..5 {
            commit(&mut s, vec![put(i)])?;
        }
        commit(&mut s, (5..10).map(put).collect())?;
        commit(&mut s, vec![Change::Erase(name(2))])?;
        commit(&mut s, vec![Change::Put(name(4), value(40))])?;
        s = Small::open(files, self.0)?;
        commit(&mut s, vec![Change::Delete(name(7)), put(11)])?;
        // a piece in a file of its own: the file first, then its name in the log; and the other way to take it away
        let piece = value(50);
        ledger.begin(vec![Change::Put(b"piece".to_vec(), piece.clone())]);
        let f = files.open("bytes/piece", true)?.unwrap();
        f.write_at(&piece, 0)?;
        f.sync()?;
        s.commit(&[Change::Put(b"piece".to_vec(), sum(&[&piece]).to_vec())])?;
        ledger.confirm();
        commit(&mut s, vec![put(12)])?;
        ledger.begin(vec![Change::Delete(b"piece".to_vec())]);
        s.commit(&[Change::Delete(b"piece".to_vec())])?;
        Small::drop_piece(files, self.0)?;
        ledger.confirm();
        commit(&mut s, vec![put(13)])
    }

    fn look(&self, s: Small, files: &SimFiles, _: &[Vec<u8>]) -> Result<Seen> {
        let mut seen = Seen { index_right: s.listed as usize == s.at.len(), ..Default::default() };
        for (name, at) in &s.at {
            let Some(place) = at else {
                seen.found.insert(name.clone(), Found::Erased);
                continue;
            };
            let read = s.read(place)?;
            // the piece's record holds its checksum; a damaged value is not served
            let found = match (read, name == b"piece") {
                (None, _) => continue,
                (Some(b), false) => Found::Value(b),
                (Some(want), true) => match files.open("bytes/piece", false)?.map(|f| all_of(&f)).transpose()? {
                    Some(b) if self.0 == NoChecksum || sum(&[&b])[..] == want => Found::Value(b),
                    _ => continue,
                },
            };
            seen.found.insert(name.clone(), found);
        }
        let mut s = s;
        s.commit(&[Change::Put(b"new".to_vec(), b"a new row".to_vec())])?;
        drop(s);
        let s = Small::open(files, self.0)?;
        seen.takes_a_new_row = match s.at.get(&b"new"[..]) {
            Some(Some(place)) => s.read(place)?.is_some_and(|b| b == b"a new row"),
            _ => false,
        };
        Ok(seen)
    }
}

fn cuts(m: Mistake) -> Report {
    let r = power_cuts(&Work(m), Plan::disks(8_000)).unwrap();
    println!("{m:?}: {r}");
    r
}

#[test]
fn nothing_is_wrong_with_the_right_one_in_100_000_cuts() {
    let r = power_cuts(&Work(Right), Plan { cut_the_opening: false, ..Plan::disks(100_000) }).unwrap();
    println!("{r}");
    assert!(r.clean() && r.disks >= 100_000 && r.second_cuts == 0, "{r}");
}

#[test]
fn nor_when_the_opening_is_cut_too() {
    let r = cuts(Right);
    assert!(r.clean() && r.second_cuts > 100, "{r}");
}

#[test]
fn a_run_is_the_same_every_time() {
    let run = || power_cuts(&Work(NoSync), Plan::disks(3_000)).unwrap();
    assert_eq!(run(), run());
}

#[test]
fn each_mistake_is_found_and_named() {
    type Count = fn(&Report) -> u64;
    let found: [(Mistake, Count); 14] = [
        (NoSync, |r| r.confirmed_lost),
        (TwoWrites, |r| r.half_a_commit),
        (NoChecksum, |r| r.wrong_bytes),
        (PassesOver, |r| r.missing_before_a_later_one),
        (ErasesWithoutRecord, |r| r.confirmed_lost),
        (ErasesUnsynced, |r| r.erased_readable),
        (LeavesText, |r| r.erased_text_in_a_file),
        (DoesNotFinish, |r| r.erased_text_in_a_file),
        (LeavesTheEnd, |r| r.takes_no_new_row),
        (IndexFirst, |r| r.index_wrong),
        (Refuses, |r| r.does_not_open),
        (Panics, |r| r.panics),
        (WritesAnew, |r| r.confirmed_lost),
        (OnlyDeletes, |r| r.erased_text_in_a_file),
    ];
    for (m, count) in found {
        let r = cuts(m);
        assert!(count(&r) > 0 && !r.clean(), "{m:?} was not found: {r}");
    }
}

/// Opening writes the log anew: only a second cut, while it opens, can find that where the first left it whole.
#[test]
fn a_mistake_in_the_opening_needs_the_second_cut() {
    let one = power_cuts(&Work(WritesAnew), Plan { cut_the_opening: false, ..Plan::disks(8_000) }).unwrap();
    let two = cuts(WritesAnew);
    assert!(two.confirmed_lost > one.confirmed_lost, "{one}\n{two}");
}

#[test]
fn an_entry_that_is_never_safe_is_found() {
    let disk = || SimFiles::new().entries_are_not_safe();
    let r = power_cuts_on(&Work(Right), Plan::disks(4_000), &disk).unwrap();
    println!("{r}");
    assert!(r.confirmed_lost > 0, "{r}");
}

/// The contract does not say that a delete is safe. Where it is, only deleting is enough.
#[test]
fn a_delete_may_come_back_unless_the_disk_says_not() {
    let r = power_cuts_on(&Work(OnlyDeletes), Plan::disks(8_000), &|| SimFiles::new().deletes_are_safe()).unwrap();
    assert!(r.clean(), "{r}");
}

#[test]
fn faults_harm_nothing_and_a_mistake_with_them_is_found() {
    let r = faults(&Work(Right), 20).unwrap();
    println!("{r}");
    assert!(r.clean() && r.disks > 500, "{r}");
    let r = faults(&Work(IgnoresSync), 20).unwrap();
    println!("{r}");
    assert!(r.confirmed_lost > 0, "{r}");
    let r = faults(&Work(IgnoresWrite), 20).unwrap();
    println!("{r}");
    assert!(r.confirmed_lost > 0, "{r}");
    // no fault, no cut: a store that ignores the errors of a sync is well where none fails
    assert!(cuts(IgnoresSync).clean());
}

#[test]
fn a_flipped_bit_is_never_served() {
    let r = flipped_bits(&Work(Right), 20_000, 7).unwrap();
    println!("{r}");
    assert!(r.served_nothing_wrong(), "{r}");
    let r = flipped_bits(&Work(NoChecksum), 5_000, 7).unwrap();
    println!("{r}");
    assert!(r.wrong_bytes > 0 && !r.served_nothing_wrong(), "{r}");
}

/// The right store is right too where no folder can be synced and a deleted file may always be back.
#[test]
fn a_host_that_cannot_sync_a_folder() {
    let disk = || SimFiles::new().names_by_file();
    let r = power_cuts_on(&Work(Right), Plan::disks(8_000), &disk).unwrap();
    assert!(r.clean(), "{r}");
    let r = power_cuts_on(&Work(NoSync), Plan::disks(8_000), &disk).unwrap();
    assert!(r.confirmed_lost > 0, "{r}");
}
