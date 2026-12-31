import sqlite3,os,tempfile,shutil
D=tempfile.mkdtemp(dir=os.path.dirname(__file__)); p=D+'/a.db'
def seen(w): return [(f,os.path.getsize(D+'/'+f)>>10,open(D+'/'+f,'rb').read().count(w)) for f in sorted(os.listdir(D))]
def conn(sd):
    c=sqlite3.connect(p,isolation_level=None); c.executescript(f'pragma journal_mode=wal; pragma secure_delete={sd};pragma cache_size=-2000;pragma temp_store=memory;'); return c
c=conn('off'); c.execute('create table t(id integer primary key,b blob)'); c.execute('create table keep(id integer primary key,b text)')
c.execute('begin'); c.executemany('insert into t values(?,?)',((i,(b'OLDTEXT'*12+os.urandom(3000+i%4000))) for i in range(3000))); c.executemany('insert into keep values(?,?)',((i,'STAYS%d'%i) for i in range(500))); c.execute('commit')
c.execute('delete from t where id%3>0'); c.execute('pragma wal_checkpoint(truncate)'); print('secure_delete off, two of three deleted',seen(b'OLDTEXT'),'free pages',c.execute('pragma freelist_count').fetchone()[0]); c.close()
c=conn('on')
while c.execute('delete from t where id in (select id from t limit 200)').rowcount: c.execute('pragma wal_checkpoint(truncate)')
print('emptied with it on',seen(b'OLDTEXT'),'free pages',c.execute('pragma freelist_count').fetchone()[0])
# use the free pages up with zeros
c.execute('create table wipe(z blob)'); m=0; n=0
while c.execute('pragma freelist_count').fetchone()[0]>0:
    c.execute('insert into wipe values(zeroblob(262144))'); n+=1; m=max(m,os.path.getsize(p+'-wal'))
    if n%4==0: c.execute('pragma wal_checkpoint(truncate)')
c.execute('pragma wal_checkpoint(truncate)'); print('free pages filled with zeros, largest wal KB',m>>10,seen(b'OLDTEXT'))
while c.execute('delete from wipe where rowid in (select rowid from wipe limit 4)').rowcount: c.execute('pragma wal_checkpoint(truncate)')
c.execute('drop table wipe'); c.execute('vacuum'); c.execute('pragma wal_checkpoint(truncate)'); print('and vacuum',seen(b'OLDTEXT'),seen(b'STAYS')[0],c.execute('pragma integrity_check').fetchone())
# readonly root / no temp folder: does an ordered read of texts spill?
c.close(); shutil.rmtree(D)
