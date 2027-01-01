//! The sketch: a log of statements is the truth, and the index is a cache that the log can rebuild.
//!
//! # The log
//!
//! One file here; a real store cuts it into segments. A record is written once and never moves. The one thing
//! that changes in place is an erased body: zeros, and the record's `state` byte.
//!
//! ```text
//! magic u8 · kind u8 (1 statement, 2 erase) · state u8 (0 live, 1 erased) · last u8 (1 ends a commit)
//! total u32 · body crc u32 · head crc u32 · names u16 · keys u16
//! statement id [32] · row id [32] · names [32] each · keys [16] each · body
//! ```
//!
//! The head crc covers everything before the body except itself and `state`. Names and keys are in the head
//! only so that the sketch needs no CBOR reader: a real store derives both from the statement.
//!
//! # What makes it safe
//!
//! - A commit is one write and one sync. `put` returns after the sync, so a confirmed row survives.
//! - The index is told of a commit only after that sync, and its own commit names the log position it covers.
//!   After a power cut it is at some earlier position, never a later one, and the log is read again from there.
//! - At the end of the log a commit counts only whole: every record sound and the last one marked `last`.
//!   What follows the last whole commit is cut off.
//! - An erasure is first a record of its own, synced. Then the body is overwritten and synced. Only then may
//!   the index move past the record, so an interrupted erasure is done again at the next open.
use crate::{rows::*, Store};
use std::{
    collections::HashMap,
    fs,
    io::{Read, Seek, SeekFrom},
    os::unix::fs::FileExt,
    path::Path,
};

const MAGIC: u8 = 0xC5;
const FIXED: usize = 20;
const STATEMENT: u8 = 1;
const ERASE: u8 = 2;

/// Where a record is: its first byte and its whole length.
pub type At = (u64, u32);

pub struct Rec {
    pub stmt: Id,
    pub id: Id,
    pub names: Vec<Id>,
    pub keys: Vec<Key>,
    pub at: At,
}

/// What an engine has to do to be the index. Nothing in it is told to anybody before the log has it.
pub trait Index {
    /// The log is indexed up to here.
    fn covers(&self) -> u64;
    /// Add records and the position after them. Seen at once; safe after the next `commit`.
    fn add(&mut self, recs: &[Rec], covers: u64);
    fn commit(&mut self);
    fn at(&self, id: &Id) -> Option<At>;
    /// The newest rows under a key.
    fn under(&self, k: &Key, limit: usize) -> Vec<At>;
    fn namers(&self, id: &Id) -> usize;
    /// Every row under a key with what it names: (rows, names).
    fn graph(&self, k: &Key) -> (usize, usize);
}

pub struct Ceg<I: Index> {
    log: fs::File,
    len: u64,
    index: I,
    /// Commit the index after this many rows.
    every: usize,
    since: usize,
}

fn u16_at(b: &[u8], i: usize) -> usize {
    u16::from_le_bytes([b[i], b[i + 1]]) as usize
}
fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}
fn id_at(b: &[u8], i: usize) -> Id {
    b[i..i + 32].try_into().unwrap()
}
fn head_len(h: &[u8]) -> usize {
    FIXED + 64 + u16_at(h, 16) * 32 + u16_at(h, 18) * 16
}
fn head_crc(h: &[u8]) -> u32 {
    let mut c = crc32fast::Hasher::new();
    c.update(&h[..2]);
    c.update(&h[3..12]);
    c.update(&h[16..]);
    c.finalize()
}

/// Append one record to `out`; where it begins in `out`, and its length.
#[allow(clippy::too_many_arguments)]
fn encode(out: &mut Vec<u8>, kind: u8, last: bool, stmt: &Id, id: &Id, names: &[Id], keys: &[Key], body: &[u8]) -> At {
    let s = out.len();
    let head = FIXED + 64 + names.len() * 32 + keys.len() * 16;
    let total = (head + body.len()) as u32;
    out.extend([MAGIC, kind, 0, last as u8]);
    out.extend(total.to_le_bytes());
    out.extend(crc32fast::hash(body).to_le_bytes());
    out.extend([0; 4]);
    out.extend((names.len() as u16).to_le_bytes());
    out.extend((keys.len() as u16).to_le_bytes());
    out.extend(stmt);
    out.extend(id);
    names.iter().for_each(|n| out.extend(n));
    keys.iter().for_each(|k| out.extend(k));
    let crc = head_crc(&out[s..]);
    out[s + 12..s + 16].copy_from_slice(&crc.to_le_bytes());
    out.extend(body);
    (s as u64, total)
}

impl<I: Index> Ceg<I> {
    pub fn open(dir: &Path, index: I, every: usize) -> Self {
        let log =
            fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(dir.join("log")).unwrap();
        let len = log.metadata().unwrap().len();
        let mut s = Ceg { log, len, index, every, since: 0 };
        let from = s.index.covers();
        assert!(from <= len, "the index is ahead of the log");
        let whole = s.replay(from);
        if whole < len {
            s.log.set_len(whole).unwrap();
            s.log.sync_all().unwrap();
            s.len = whole;
        }
        if from < whole {
            s.index.commit();
        }
        s
    }

    /// Index every whole commit from `from` on, and finish erasures. Where the last whole commit ends.
    fn replay(&mut self, from: u64) -> u64 {
        let mut r = std::io::BufReader::with_capacity(1 << 20, self.log.try_clone().unwrap());
        r.seek(SeekFrom::Start(from)).unwrap();
        let (mut at, mut whole) = (from, from);
        let (mut recs, mut erased) = (vec![], vec![]);
        while at + FIXED as u64 <= self.len {
            let mut h = vec![0; FIXED];
            r.read_exact(&mut h).unwrap();
            let (total, head) = (u64::from(u32_at(&h, 4)), head_len(&h));
            if h[0] != MAGIC || total < head as u64 || at + total > self.len {
                break;
            }
            h.resize(head, 0);
            r.read_exact(&mut h[FIXED..]).unwrap();
            if head_crc(&h) != u32_at(&h, 12) {
                break;
            }
            let mut body = vec![0; total as usize - head];
            r.read_exact(&mut body).unwrap();
            let sound = h[2] == 1 || crc32fast::hash(&body) == u32_at(&h, 8) || self.is_erased_later(&h, at + total);
            if !sound {
                break;
            }
            let (id, names) = (id_at(&h, FIXED + 32), u16_at(&h, 16));
            let keys_at = FIXED + 64 + names * 32;
            if h[1] == ERASE {
                erased.push(id);
            } else {
                recs.push(Rec {
                    stmt: id_at(&h, FIXED),
                    id,
                    names: (0..names).map(|i| id_at(&h, FIXED + 64 + i * 32)).collect(),
                    keys: (0..u16_at(&h, 18)).map(|i| h[keys_at + i * 16..][..16].try_into().unwrap()).collect(),
                    at: (at, total as u32),
                });
            }
            at += total;
            if h[3] == 1 {
                whole = at;
                self.since += recs.len();
                self.index.add(&std::mem::take(&mut recs), whole);
                std::mem::take(&mut erased).iter().for_each(|id| self.wipe(id));
                if self.since >= 5000 {
                    self.index.commit();
                    self.since = 0;
                }
            }
        }
        whole
    }

    /// Whether a later record erases this one: its body may be half overwritten.
    fn is_erased_later(&self, head: &[u8], mut at: u64) -> bool {
        let mut h = [0; FIXED + 64];
        while at + h.len() as u64 <= self.len {
            self.log.read_exact_at(&mut h, at).unwrap();
            if h[0] != MAGIC || u32_at(&h, 4) == 0 {
                return false;
            }
            if h[1] == ERASE && h[FIXED + 32..] == head[FIXED + 32..FIXED + 64] {
                return true;
            }
            at += u64::from(u32_at(&h, 4));
        }
        false
    }

    /// Overwrite a statement's body. Doing it twice is the same as once.
    fn wipe(&self, id: &Id) {
        let Some((at, total)) = self.index.at(id) else { return };
        let mut h = [0; FIXED];
        self.log.read_exact_at(&mut h, at).unwrap();
        let head = head_len(&h);
        self.log.write_all_at(&vec![0; total as usize - head], at + head as u64).unwrap();
        self.log.write_all_at(&[1], at + 2).unwrap();
        self.log.sync_data().unwrap();
    }

    fn body(&self, (at, total): At) -> Vec<u8> {
        let mut b = vec![0; total as usize];
        self.log.read_exact_at(&mut b, at).unwrap();
        if b[2] == 1 {
            return vec![];
        }
        let head = head_len(&b);
        b.split_off(head)
    }

    fn append(&mut self, b: &[u8]) {
        self.log.write_all_at(b, self.len).unwrap();
        self.log.sync_data().unwrap();
        self.len += b.len() as u64;
    }
}

impl<I: Index> Store for Ceg<I> {
    fn put(&mut self, rows: &[Row]) {
        let mut b = Vec::with_capacity(rows.len() * 5200);
        let mut recs = Vec::with_capacity(rows.len());
        for (i, r) in rows.iter().enumerate() {
            let last = i + 1 == rows.len();
            let (at, total) = encode(&mut b, STATEMENT, last, &r.stmt, &r.id, &r.names, &r.keys, &r.bytes);
            recs.push(Rec {
                stmt: r.stmt,
                id: r.id,
                names: r.names.clone(),
                keys: r.keys.clone(),
                at: (self.len + at, total),
            });
        }
        self.append(&b);
        self.index.add(&recs, self.len);
        self.since += rows.len();
        if self.since >= self.every {
            self.index.commit();
            self.since = 0;
        }
    }
    fn get(&mut self, id: &Id) -> Option<Vec<u8>> {
        Some(self.body(self.index.at(id)?))
    }
    fn newest(&mut self, k: &Key, limit: usize) -> usize {
        self.index.under(k, limit).into_iter().map(|at| self.body(at).len()).sum()
    }
    fn namers(&mut self, id: &Id) -> usize {
        self.index.namers(id)
    }
    fn graph(&mut self, k: &Key) -> (usize, usize) {
        self.index.graph(k)
    }
    fn erase(&mut self, id: &Id) {
        let mut b = vec![];
        encode(&mut b, ERASE, true, &[0; 32], id, &[], &[], &[]);
        self.append(&b);
        self.wipe(id);
        self.index.add(&[], self.len);
    }
    fn close(mut self: Box<Self>) {
        self.index.commit();
    }
}

/// Every lookup in memory: nothing to go wrong, and all of it rebuilt at each open.
#[derive(Default)]
pub struct Memory {
    covers: u64,
    ids: HashMap<Id, u32>,
    stmts: HashMap<Id, u32>,
    at: Vec<At>,
    names: Vec<Vec<Id>>,
    named: HashMap<Id, Vec<u32>>,
    keys: HashMap<Key, Vec<u32>>,
}

impl Index for Memory {
    fn covers(&self) -> u64 {
        self.covers
    }
    fn add(&mut self, recs: &[Rec], covers: u64) {
        for r in recs {
            let n = self.at.len() as u32;
            self.at.push(r.at);
            self.names.push(r.names.clone());
            self.ids.insert(r.id, n);
            self.stmts.insert(r.stmt, n);
            r.names.iter().for_each(|x| self.named.entry(*x).or_default().push(n));
            r.keys.iter().for_each(|x| self.keys.entry(*x).or_default().push(n));
        }
        self.covers = covers;
    }
    fn commit(&mut self) {}
    fn at(&self, id: &Id) -> Option<At> {
        self.ids.get(id).map(|n| self.at[*n as usize])
    }
    fn under(&self, k: &Key, limit: usize) -> Vec<At> {
        self.keys.get(k).map_or(vec![], |v| v.iter().rev().take(limit).map(|n| self.at[*n as usize]).collect())
    }
    fn namers(&self, id: &Id) -> usize {
        self.named.get(id).map_or(0, Vec::len)
    }
    fn graph(&self, k: &Key) -> (usize, usize) {
        self.keys.get(k).map_or((0, 0), |v| (v.len(), v.iter().map(|n| self.names[*n as usize].len()).sum()))
    }
}

#[cfg(feature = "redb")]
pub mod in_redb {
    use super::*;
    use redb::{Builder, Database, Durability, ReadableDatabase, ReadableTable, TableDefinition};

    // A row's number in arrival order stands for it everywhere: 8 bytes, not 32.
    const AT: TableDefinition<u64, At> = TableDefinition::new("at");
    const IDS: TableDefinition<&Id, u64> = TableDefinition::new("ids");
    const STMTS: TableDefinition<&Id, u64> = TableDefinition::new("statements");
    const NAMES: TableDefinition<u64, &[u8]> = TableDefinition::new("names");
    const NAMED: TableDefinition<(&Id, u64), ()> = TableDefinition::new("named");
    const KEYS: TableDefinition<(&Key, u64), ()> = TableDefinition::new("keys");
    const META: TableDefinition<u8, u64> = TableDefinition::new("meta");
    const COVERS: u8 = 0;
    const COUNT: u8 = 1;

    pub struct InRedb {
        db: Database,
        covers: u64,
        n: u64,
    }

    impl InRedb {
        /// An index that does not open is thrown away: the log has all of it.
        pub fn open(dir: &Path) -> Self {
            let file = dir.join("index");
            let make = || Builder::new().set_cache_size(8 << 20).create(&file);
            let db = make().unwrap_or_else(|_| {
                fs::remove_file(&file).unwrap();
                make().unwrap()
            });
            let t = db.begin_write().unwrap();
            let (covers, n);
            {
                t.open_table(AT).unwrap();
                t.open_table(IDS).unwrap();
                t.open_table(STMTS).unwrap();
                t.open_table(NAMES).unwrap();
                t.open_table(NAMED).unwrap();
                t.open_table(KEYS).unwrap();
                let m = t.open_table(META).unwrap();
                covers = m.get(COVERS).unwrap().map_or(0, |v| v.value());
                n = m.get(COUNT).unwrap().map_or(0, |v| v.value());
            }
            t.commit().unwrap();
            InRedb { db, covers, n }
        }
    }

    impl Index for InRedb {
        fn covers(&self) -> u64 {
            self.covers
        }
        fn add(&mut self, recs: &[Rec], covers: u64) {
            let mut t = self.db.begin_write().unwrap();
            t.set_durability(Durability::None).unwrap();
            {
                let mut at = t.open_table(AT).unwrap();
                let mut ids = t.open_table(IDS).unwrap();
                let mut stmts = t.open_table(STMTS).unwrap();
                let mut names = t.open_table(NAMES).unwrap();
                let mut named = t.open_table(NAMED).unwrap();
                let mut keys = t.open_table(KEYS).unwrap();
                for r in recs {
                    self.n += 1;
                    at.insert(self.n, r.at).unwrap();
                    ids.insert(&r.id, self.n).unwrap();
                    stmts.insert(&r.stmt, self.n).unwrap();
                    names.insert(self.n, &r.names.concat()[..]).unwrap();
                    for x in &r.names {
                        named.insert((x, self.n), ()).unwrap();
                    }
                    for x in &r.keys {
                        keys.insert((x, self.n), ()).unwrap();
                    }
                }
                let mut m = t.open_table(META).unwrap();
                m.insert(COVERS, covers).unwrap();
                m.insert(COUNT, self.n).unwrap();
            }
            t.commit().unwrap();
            self.covers = covers;
        }
        fn commit(&mut self) {
            self.db.begin_write().unwrap().commit().unwrap();
        }
        fn at(&self, id: &Id) -> Option<At> {
            let t = self.db.begin_read().unwrap();
            let n = t.open_table(IDS).unwrap().get(id).unwrap()?.value();
            t.open_table(AT).unwrap().get(n).unwrap().map(|v| v.value())
        }
        fn under(&self, k: &Key, limit: usize) -> Vec<At> {
            let t = self.db.begin_read().unwrap();
            let (at, keys) = (t.open_table(AT).unwrap(), t.open_table(KEYS).unwrap());
            let rows = keys.range((k, 0)..=(k, u64::MAX)).unwrap().rev().take(limit);
            rows.map(|e| at.get(e.unwrap().0.value().1).unwrap().unwrap().value()).collect()
        }
        fn namers(&self, id: &Id) -> usize {
            let t = self.db.begin_read().unwrap();
            let named = t.open_table(NAMED).unwrap();
            let r = named.range((id, 0)..=(id, u64::MAX)).unwrap();
            r.count()
        }
        fn graph(&self, k: &Key) -> (usize, usize) {
            let t = self.db.begin_read().unwrap();
            let (keys, names) = (t.open_table(KEYS).unwrap(), t.open_table(NAMES).unwrap());
            let mut v = (0, 0);
            for e in keys.range((k, 0)..=(k, u64::MAX)).unwrap() {
                v.0 += 1;
                v.1 += names.get(e.unwrap().0.value().1).unwrap().unwrap().value().len() / 32;
            }
            v
        }
    }
}

#[cfg(feature = "sqlite")]
pub mod in_sqlite {
    use super::*;
    use rusqlite::Connection;

    pub struct InSqlite {
        c: Connection,
        covers: u64,
        n: i64,
        open: bool,
    }

    impl InSqlite {
        pub fn open(dir: &Path) -> Self {
            let c = Connection::open(dir.join("index")).unwrap();
            let checkpoint = std::env::var("CHECKPOINT").unwrap_or("1000".into());
            c.execute_batch(&format!(
                "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA cache_size=-8000;
                 PRAGMA wal_autocheckpoint={checkpoint};
                 CREATE TABLE IF NOT EXISTS at(n INTEGER PRIMARY KEY, id BLOB NOT NULL, stmt BLOB NOT NULL,
                     off INTEGER NOT NULL, len INTEGER NOT NULL, names BLOB NOT NULL);
                 CREATE UNIQUE INDEX IF NOT EXISTS at_id ON at(id);
                 CREATE UNIQUE INDEX IF NOT EXISTS at_stmt ON at(stmt);
                 CREATE TABLE IF NOT EXISTS named(id BLOB, n INTEGER, PRIMARY KEY(id, n)) WITHOUT ROWID;
                 CREATE TABLE IF NOT EXISTS keys(key BLOB, n INTEGER, PRIMARY KEY(key, n)) WITHOUT ROWID;
                 CREATE TABLE IF NOT EXISTS meta(k INTEGER PRIMARY KEY, v INTEGER NOT NULL);"
            ))
            .unwrap();
            c.set_prepared_statement_cache_capacity(32);
            let one = |q: &str| c.query_row(q, [], |r| r.get::<_, i64>(0)).unwrap();
            let covers = one("SELECT coalesce((SELECT v FROM meta WHERE k=0), 0)") as u64;
            let n = one("SELECT coalesce(max(n), 0) FROM at");
            InSqlite { c, covers, n, open: false }
        }
    }

    impl Index for InSqlite {
        fn covers(&self) -> u64 {
            self.covers
        }
        fn add(&mut self, recs: &[Rec], covers: u64) {
            if !self.open {
                self.c.execute_batch("BEGIN IMMEDIATE").unwrap();
                self.open = true;
            }
            let mut at = self.c.prepare_cached("INSERT INTO at VALUES(?,?,?,?,?,?)").unwrap();
            let mut named = self.c.prepare_cached("INSERT INTO named VALUES(?,?)").unwrap();
            let mut keys = self.c.prepare_cached("INSERT INTO keys VALUES(?,?)").unwrap();
            for r in recs {
                self.n += 1;
                at.execute((self.n, &r.id[..], &r.stmt[..], r.at.0 as i64, r.at.1, r.names.concat())).unwrap();
                r.names.iter().for_each(|x| _ = named.execute((&x[..], self.n)).unwrap());
                r.keys.iter().for_each(|x| _ = keys.execute((&x[..], self.n)).unwrap());
            }
            let set = "INSERT INTO meta VALUES(0,?1) ON CONFLICT(k) DO UPDATE SET v=?1";
            self.c.prepare_cached(set).unwrap().execute([covers as i64]).unwrap();
            self.covers = covers;
        }
        fn commit(&mut self) {
            if std::mem::take(&mut self.open) {
                self.c.execute_batch("COMMIT").unwrap();
            }
        }
        fn at(&self, id: &Id) -> Option<At> {
            let mut s = self.c.prepare_cached("SELECT off,len FROM at WHERE id=?").unwrap();
            s.query_row([&id[..]], |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?))).ok()
        }
        fn under(&self, k: &Key, limit: usize) -> Vec<At> {
            let q = "SELECT a.off,a.len FROM keys k JOIN at a ON a.n=k.n WHERE k.key=? ORDER BY k.n DESC LIMIT ?";
            let mut s = self.c.prepare_cached(q).unwrap();
            let r = s.query_map((&k[..], limit as i64), |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?))).unwrap();
            r.map(Result::unwrap).collect()
        }
        fn namers(&self, id: &Id) -> usize {
            let mut s = self.c.prepare_cached("SELECT count(*) FROM named WHERE id=?").unwrap();
            s.query_row([&id[..]], |r| r.get::<_, i64>(0)).unwrap() as usize
        }
        fn graph(&self, k: &Key) -> (usize, usize) {
            let q = "SELECT length(a.names) FROM keys k JOIN at a ON a.n=k.n WHERE k.key=?";
            let mut s = self.c.prepare_cached(q).unwrap();
            let r = s.query_map([&k[..]], |r| r.get::<_, i64>(0)).unwrap();
            r.fold((0, 0), |v, l| (v.0 + 1, v.1 + l.unwrap() as usize / 32))
        }
    }
}
