//! The same facts kept whole in one engine each: rows, "who names it", and keys.
use crate::{rows::*, Store};
use std::path::Path;

fn numbered(a: &[u8], n: u64) -> Vec<u8> {
    [a, &n.to_be_bytes()[..]].concat()
}

#[cfg(feature = "sqlite")]
pub mod sqlite {
    use super::*;
    use rusqlite::Connection;

    fn tune(c: &Connection, sync: &str) {
        let checkpoint = std::env::var("CHECKPOINT").unwrap_or("1000".into());
        c.execute_batch(&format!(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous={sync}; PRAGMA wal_autocheckpoint={checkpoint};
             PRAGMA secure_delete=ON; PRAGMA cache_size=-8000;"
        ))
        .unwrap();
        c.set_prepared_statement_cache_capacity(32);
    }
    fn checkpoint(c: &Connection) {
        c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get::<_, i64>(0)).unwrap();
    }
    fn count(c: &Connection, q: &str, id: &Id) -> usize {
        c.prepare_cached(q).unwrap().query_row([&id[..]], |r| r.get::<_, i64>(0)).unwrap() as usize
    }

    /// SQLite with four small tables in place of ours.
    pub struct Slim {
        c: Connection,
        n: i64,
    }

    impl Slim {
        pub fn open(dir: &Path, sync: &str) -> Self {
            let c = Connection::open(dir.join("db")).unwrap();
            tune(&c, sync);
            c.execute_batch(
                "CREATE TABLE IF NOT EXISTS rows(n INTEGER PRIMARY KEY, id BLOB NOT NULL, stmt BLOB NOT NULL, bytes BLOB NOT NULL);
                 CREATE UNIQUE INDEX IF NOT EXISTS rows_id ON rows(id);
                 CREATE UNIQUE INDEX IF NOT EXISTS rows_stmt ON rows(stmt);
                 CREATE TABLE IF NOT EXISTS names(n INTEGER PRIMARY KEY, ids BLOB NOT NULL);
                 CREATE TABLE IF NOT EXISTS named(id BLOB, n INTEGER, PRIMARY KEY(id, n)) WITHOUT ROWID;
                 CREATE TABLE IF NOT EXISTS keys(key BLOB, n INTEGER, PRIMARY KEY(key, n)) WITHOUT ROWID;",
            )
            .unwrap();
            let n = c.query_row("SELECT coalesce(max(n), 0) FROM rows", [], |r| r.get(0)).unwrap();
            Slim { c, n }
        }
    }

    impl Store for Slim {
        fn put(&mut self, rows: &[Row]) {
            let t = self.c.transaction().unwrap();
            for r in rows {
                self.n += 1;
                let run = |q: &str, p: &[&dyn rusqlite::ToSql]| _ = t.prepare_cached(q).unwrap().execute(p).unwrap();
                run("INSERT INTO rows VALUES(?,?,?,?)", &[&self.n, &&r.id[..], &&r.stmt[..], &r.bytes]);
                run("INSERT INTO names VALUES(?,?)", &[&self.n, &r.names.concat()]);
                r.names.iter().for_each(|x| run("INSERT INTO named VALUES(?,?)", &[&&x[..], &self.n]));
                r.keys.iter().for_each(|x| run("INSERT INTO keys VALUES(?,?)", &[&&x[..], &self.n]));
            }
            t.commit().unwrap();
        }
        fn get(&mut self, id: &Id) -> Option<Vec<u8>> {
            let mut s = self.c.prepare_cached("SELECT bytes FROM rows WHERE id=?").unwrap();
            s.query_row([&id[..]], |r| r.get(0)).ok()
        }
        fn newest(&mut self, k: &Key, limit: usize) -> usize {
            let q = "SELECT r.bytes FROM keys k JOIN rows r ON r.n=k.n WHERE k.key=? ORDER BY k.n DESC LIMIT ?";
            let mut s = self.c.prepare_cached(q).unwrap();
            let r = s.query_map((&k[..], limit as i64), |r| r.get::<_, Vec<u8>>(0)).unwrap();
            r.map(|b| b.unwrap().len()).sum()
        }
        fn namers(&mut self, id: &Id) -> usize {
            count(&self.c, "SELECT count(*) FROM named WHERE id=?", id)
        }
        fn graph(&mut self, k: &Key) -> (usize, usize) {
            let q = "SELECT length(o.ids) FROM keys k JOIN names o ON o.n=k.n WHERE k.key=?";
            let mut s = self.c.prepare_cached(q).unwrap();
            let r = s.query_map([&k[..]], |r| r.get::<_, i64>(0)).unwrap();
            r.fold((0, 0), |v, l| (v.0 + 1, v.1 + l.unwrap() as usize / 32))
        }
        fn erase(&mut self, id: &Id) {
            self.c.execute("UPDATE rows SET bytes=x'' WHERE id=?", [&id[..]]).unwrap();
            checkpoint(&self.c);
        }
    }

    /// Our statement table and names table as 63.8.0 has them, with all their indexes (`ceg.sql`, which
    /// `schema.py` writes from the migrations). Only these two: an admission also writes other tables.
    pub struct Today {
        c: Connection,
        us: i64,
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    impl Today {
        pub fn open(dir: &Path) -> Self {
            let new = !dir.join("db").exists();
            let c = Connection::open(dir.join("db")).unwrap();
            tune(&c, "NORMAL");
            if new {
                let sql = std::env::var("CEG_SQL").unwrap_or("ceg.sql".into());
                c.execute_batch(&std::fs::read_to_string(sql).expect("run schema.py first")).unwrap();
            }
            let us = c.query_row("SELECT coalesce(max(admitted_us), 0) FROM ceg_statements", [], |r| r.get(0)).unwrap();
            Today { c, us }
        }
    }

    impl Store for Today {
        fn put(&mut self, rows: &[Row]) {
            let t = self.c.transaction().unwrap();
            for r in rows {
                self.us += 1;
                let who = |k: &Key| format!("urn:ietf:params:oauth:ckt:sha-256:{}", hex(k));
                let (family, kid) =
                    (format!("family:{}", hex(&r.keys[0][..4])), [&r.keys[1][..], &r.keys[1][..]].concat());
                t.prepare_cached(
                    "INSERT INTO ceg_statements(statement_id,row_id,typ,row_type,family,kid,iss,sub,author,asserted_at_ms,
                         bytes,admitted_us,first_held_us,address,index_v)
                     VALUES(?1,?2,'ceg-row/2','scores',?3,?4,?5,?6,?5,?7,?8,?7,?7,?9,3)",
                )
                .unwrap()
                .execute(rusqlite::params![
                    &r.stmt[..], &r.id[..], family, kid, who(&r.keys[1]), who(&r.keys[2]), self.us, r.bytes, hex(&r.keys[4])
                ])
                .unwrap();
                for n in &r.names {
                    let q = "INSERT INTO ceg_row_names VALUES(?,?,'also:cites')";
                    t.prepare_cached(q).unwrap().execute((&r.id[..], &n[..])).unwrap();
                }
            }
            t.commit().unwrap();
        }
        fn get(&mut self, id: &Id) -> Option<Vec<u8>> {
            let mut s = self.c.prepare_cached("SELECT bytes FROM ceg_statements WHERE row_id=?").unwrap();
            s.query_row([&id[..]], |r| r.get(0)).ok()
        }
        fn newest(&mut self, k: &Key, limit: usize) -> usize {
            // the index is by address and row id: no newest first, so this is fifty of them in id order
            let mut s = self
                .c
                .prepare_cached("SELECT bytes FROM ceg_statements WHERE address=? ORDER BY row_id LIMIT ?")
                .unwrap();
            let r = s.query_map((hex(k), limit as i64), |r| r.get::<_, Vec<u8>>(0)).unwrap();
            r.map(|b| b.unwrap().len()).sum()
        }
        fn namers(&mut self, id: &Id) -> usize {
            count(&self.c, "SELECT count(*) FROM ceg_row_names WHERE named_row_id=?", id)
        }
        fn graph(&mut self, k: &Key) -> (usize, usize) {
            let q = "SELECT s.row_id FROM ceg_statements s LEFT JOIN ceg_row_names n ON n.row_id=s.row_id WHERE s.address=?";
            let mut s = self.c.prepare_cached(q).unwrap();
            let (mut v, mut last) = ((0, 0), vec![]);
            for id in s.query_map([hex(k)], |r| r.get::<_, Vec<u8>>(0)).unwrap() {
                let id = id.unwrap();
                v.1 += 1;
                if id != last {
                    v.0 += 1;
                    last = id;
                }
            }
            v
        }
        fn erase(&mut self, id: &Id) {
            self.c.execute("UPDATE ceg_statements SET bytes=x'' WHERE row_id=?", [&id[..]]).unwrap();
            checkpoint(&self.c);
        }
    }
}

#[cfg(feature = "redb")]
pub mod in_redb {
    use super::*;
    use redb::{Builder, Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};

    const ROWS: TableDefinition<u64, &[u8]> = TableDefinition::new("rows");
    const IDS: TableDefinition<&Id, u64> = TableDefinition::new("ids");
    const STMTS: TableDefinition<&Id, u64> = TableDefinition::new("statements");
    const NAMES: TableDefinition<u64, &[u8]> = TableDefinition::new("names");
    const NAMED: TableDefinition<(&Id, u64), ()> = TableDefinition::new("named");
    const KEYS: TableDefinition<(&Key, u64), ()> = TableDefinition::new("keys");

    pub struct Redb {
        db: Database,
        n: u64,
    }

    impl Redb {
        pub fn open(dir: &Path) -> Self {
            let db = Builder::new().set_cache_size(8 << 20).create(dir.join("redb")).unwrap();
            let t = db.begin_write().unwrap();
            t.open_table(ROWS).unwrap();
            t.open_table(STMTS).unwrap();
            t.open_table(NAMES).unwrap();
            t.open_table(NAMED).unwrap();
            t.open_table(KEYS).unwrap();
            let n = t.open_table(IDS).unwrap().len().unwrap();
            t.commit().unwrap();
            Redb { db, n }
        }
    }

    impl Store for Redb {
        fn put(&mut self, rows: &[Row]) {
            let t = self.db.begin_write().unwrap();
            for r in rows {
                self.n += 1;
                t.open_table(ROWS).unwrap().insert(self.n, &r.bytes[..]).unwrap();
                t.open_table(IDS).unwrap().insert(&r.id, self.n).unwrap();
                t.open_table(STMTS).unwrap().insert(&r.stmt, self.n).unwrap();
                t.open_table(NAMES).unwrap().insert(self.n, &r.names.concat()[..]).unwrap();
                let (mut named, mut keys) = (t.open_table(NAMED).unwrap(), t.open_table(KEYS).unwrap());
                r.names.iter().for_each(|x| drop(named.insert((x, self.n), ()).unwrap()));
                r.keys.iter().for_each(|x| drop(keys.insert((x, self.n), ()).unwrap()));
            }
            t.commit().unwrap();
        }
        fn get(&mut self, id: &Id) -> Option<Vec<u8>> {
            let t = self.db.begin_read().unwrap();
            let n = t.open_table(IDS).unwrap().get(id).unwrap()?.value();
            let v = t.open_table(ROWS).unwrap().get(n).unwrap();
            v.map(|v| v.value().to_vec())
        }
        fn newest(&mut self, k: &Key, limit: usize) -> usize {
            let t = self.db.begin_read().unwrap();
            let (rows, keys) = (t.open_table(ROWS).unwrap(), t.open_table(KEYS).unwrap());
            let r = keys.range((k, 0)..=(k, u64::MAX)).unwrap().rev().take(limit);
            r.map(|e| rows.get(e.unwrap().0.value().1).unwrap().unwrap().value().to_vec().len()).sum()
        }
        fn namers(&mut self, id: &Id) -> usize {
            let t = self.db.begin_read().unwrap();
            let named = t.open_table(NAMED).unwrap();
            let r = named.range((id, 0)..=(id, u64::MAX)).unwrap();
            r.count()
        }
        fn graph(&mut self, k: &Key) -> (usize, usize) {
            let t = self.db.begin_read().unwrap();
            let (names, keys) = (t.open_table(NAMES).unwrap(), t.open_table(KEYS).unwrap());
            let mut v = (0, 0);
            for e in keys.range((k, 0)..=(k, u64::MAX)).unwrap() {
                v.0 += 1;
                v.1 += names.get(e.unwrap().0.value().1).unwrap().unwrap().value().len() / 32;
            }
            v
        }
        fn erase(&mut self, id: &Id) {
            let t = self.db.begin_write().unwrap();
            let n = t.open_table(IDS).unwrap().get(id).unwrap().unwrap().value();
            t.open_table(ROWS).unwrap().remove(n).unwrap();
            t.commit().unwrap();
        }
    }
}

#[cfg(feature = "lmdb")]
pub mod lmdb {
    use super::*;
    use heed::{byteorder::BE, types::*, Database, Env, EnvOpenOptions};

    pub struct Lmdb {
        env: Env,
        rows: Database<U64<BE>, Bytes>,
        ids: Database<Bytes, U64<BE>>,
        stmts: Database<Bytes, U64<BE>>,
        names: Database<U64<BE>, Bytes>,
        named: Database<Bytes, Unit>,
        keys: Database<Bytes, Unit>,
        n: u64,
    }

    impl Lmdb {
        pub fn open(dir: &Path) -> Self {
            // SAFETY: the benchmark opens each folder once
            let env = unsafe { EnvOpenOptions::new().map_size(8 << 30).max_dbs(8).open(dir).unwrap() };
            let mut t = env.write_txn().unwrap();
            let rows = env.create_database(&mut t, Some("rows")).unwrap();
            let ids: Database<Bytes, U64<BE>> = env.create_database(&mut t, Some("ids")).unwrap();
            let stmts = env.create_database(&mut t, Some("statements")).unwrap();
            let names = env.create_database(&mut t, Some("names")).unwrap();
            let named = env.create_database(&mut t, Some("named")).unwrap();
            let keys = env.create_database(&mut t, Some("keys")).unwrap();
            let n = ids.len(&t).unwrap();
            t.commit().unwrap();
            Lmdb { env, rows, ids, stmts, names, named, keys, n }
        }
    }

    impl Store for Lmdb {
        fn put(&mut self, rows: &[Row]) {
            let mut t = self.env.write_txn().unwrap();
            for r in rows {
                self.n += 1;
                self.rows.put(&mut t, &self.n, &r.bytes).unwrap();
                self.ids.put(&mut t, &r.id, &self.n).unwrap();
                self.stmts.put(&mut t, &r.stmt, &self.n).unwrap();
                self.names.put(&mut t, &self.n, &r.names.concat()).unwrap();
                r.names.iter().for_each(|x| self.named.put(&mut t, &numbered(x, self.n), &()).unwrap());
                r.keys.iter().for_each(|x| self.keys.put(&mut t, &numbered(x, self.n), &()).unwrap());
            }
            t.commit().unwrap();
        }
        fn get(&mut self, id: &Id) -> Option<Vec<u8>> {
            let t = self.env.read_txn().unwrap();
            let n = self.ids.get(&t, id).unwrap()?;
            self.rows.get(&t, &n).unwrap().map(<[u8]>::to_vec)
        }
        fn newest(&mut self, k: &Key, limit: usize) -> usize {
            let t = self.env.read_txn().unwrap();
            let r = self.keys.rev_prefix_iter(&t, k).unwrap().take(limit);
            r.map(|e| {
                let n = u64::from_be_bytes(e.unwrap().0[16..].try_into().unwrap());
                self.rows.get(&t, &n).unwrap().unwrap().to_vec().len()
            })
            .sum()
        }
        fn namers(&mut self, id: &Id) -> usize {
            let t = self.env.read_txn().unwrap();
            let r = self.named.prefix_iter(&t, id).unwrap();
            r.count()
        }
        fn graph(&mut self, k: &Key) -> (usize, usize) {
            let t = self.env.read_txn().unwrap();
            let mut v = (0, 0);
            for e in self.keys.prefix_iter(&t, k).unwrap() {
                let n = u64::from_be_bytes(e.unwrap().0[16..].try_into().unwrap());
                v.0 += 1;
                v.1 += self.names.get(&t, &n).unwrap().unwrap().len() / 32;
            }
            v
        }
        fn erase(&mut self, id: &Id) {
            let mut t = self.env.write_txn().unwrap();
            let n = self.ids.get(&t, id).unwrap().unwrap();
            self.rows.delete(&mut t, &n).unwrap();
            t.commit().unwrap();
        }
    }
}

#[cfg(feature = "fjall")]
pub mod in_fjall {
    use super::*;
    use fjall::{Database, Keyspace, KeyspaceCreateOptions, KvSeparationOptions, PersistMode};

    pub struct Fjall {
        db: Database,
        rows: Keyspace,
        ids: Keyspace,
        stmts: Keyspace,
        names: Keyspace,
        named: Keyspace,
        keys: Keyspace,
        n: u64,
    }

    impl Fjall {
        pub fn open(dir: &Path) -> Self {
            let db = Database::builder(dir).cache_size(8 << 20).open().unwrap();
            let apart = || KeyspaceCreateOptions::default().with_kv_separation(Some(KvSeparationOptions::default()));
            let rows = db.keyspace("rows", apart).unwrap();
            let make = |name: &str| db.keyspace(name, KeyspaceCreateOptions::default).unwrap();
            let (ids, stmts, names) = (make("ids"), make("statements"), make("names"));
            let (named, keys) = (make("named"), make("keys"));
            let last = rows.last_key_value().map(|g| g.key().unwrap());
            let n = last.map_or(0, |k| u64::from_be_bytes(k[..].try_into().unwrap()));
            Fjall { db, rows, ids, stmts, names, named, keys, n }
        }
    }

    impl Store for Fjall {
        fn put(&mut self, rows: &[Row]) {
            let mut b = self.db.batch();
            for r in rows {
                self.n += 1;
                let n = self.n.to_be_bytes();
                b.insert(&self.rows, n, &r.bytes[..]);
                b.insert(&self.ids, r.id, n);
                b.insert(&self.stmts, r.stmt, n);
                b.insert(&self.names, n, r.names.concat());
                r.names.iter().for_each(|x| b.insert(&self.named, numbered(x, self.n), []));
                r.keys.iter().for_each(|x| b.insert(&self.keys, numbered(x, self.n), []));
            }
            b.commit().unwrap();
            self.db.persist(PersistMode::SyncData).unwrap();
        }
        fn get(&mut self, id: &Id) -> Option<Vec<u8>> {
            let n = self.ids.get(id).unwrap()?;
            self.rows.get(n).unwrap().map(|v| v.to_vec())
        }
        fn newest(&mut self, k: &Key, limit: usize) -> usize {
            let r = self.keys.prefix(k).rev().take(limit);
            r.map(|g| self.rows.get(&g.key().unwrap()[16..]).unwrap().unwrap().to_vec().len()).sum()
        }
        fn namers(&mut self, id: &Id) -> usize {
            self.named.prefix(id).count()
        }
        fn graph(&mut self, k: &Key) -> (usize, usize) {
            let mut v = (0, 0);
            for g in self.keys.prefix(k) {
                v.0 += 1;
                v.1 += self.names.get(&g.key().unwrap()[16..]).unwrap().unwrap().len() / 32;
            }
            v
        }
        fn erase(&mut self, id: &Id) {
            let n = self.ids.get(id).unwrap().unwrap();
            self.rows.remove(n).unwrap();
            self.db.persist(PersistMode::SyncAll).unwrap();
        }
    }
}
