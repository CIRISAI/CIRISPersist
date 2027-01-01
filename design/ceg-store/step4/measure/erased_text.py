import sqlite3,os,tempfile,shutil
print('sqlite',sqlite3.sqlite_version,[r[0] for r in sqlite3.connect(':memory:').execute('pragma compile_options') if 'STAT' in r[0] or 'SECURE' in r[0]])
D=tempfile.mkdtemp(dir=os.path.dirname(__file__))
def seen(w):
    out=[]
    for f in sorted(os.listdir(D)):
        n=open(D+'/'+f,'rb').read().count(w)
        out.append((f,os.path.getsize(D+'/'+f)>>10,n))
    return out
def conn(p,sd): 
    c=sqlite3.connect(p,isolation_level=None); c.executescript(f'pragma journal_mode=wal; pragma synchronous=normal; pragma secure_delete={sd};pragma cache_size=-2000;'); return c
def fill(c,w,n=2000):
    c.execute('create table t(id integer primary key,k text,b blob)'); c.execute('create index i on t(k)')
    c.execute('begin'); c.executemany('insert into t values(?,?,?)',((i,f'KEY{w}{i%50}',(w*12+os.urandom(900).hex()).encode()) for i in range(n))); c.execute('commit')
p=D+'/a.db'
c=conn(p,'off'); fill(c,'OLDTEXT'); c.execute('delete from t where id<1000'); c.execute('pragma wal_checkpoint(truncate)')
print('1 delete with secure_delete off  ',seen(b'OLDTEXT'))
c.close(); c=conn(p,'on')
print('2 the same file opened with it on',seen(b'OLDTEXT'),'freelist',c.execute('pragma freelist_count').fetchone())
c.execute('delete from t'); c.execute('pragma wal_checkpoint(truncate)')
print('3 all the rest deleted, on       ',seen(b'OLDTEXT'),'rows',c.execute('select count(*) from t').fetchone())
c.execute('vacuum');print('4 vacuum, no checkpoint          ',seen(b'OLDTEXT')); c.execute('pragma wal_checkpoint(truncate)'); print('4b and a checkpoint              ',seen(b'OLDTEXT'))
c.close(); shutil.rmtree(D); os.mkdir(D)
c=conn(p,'on'); fill(c,'NEWTEXT',6000); c.execute('pragma wal_checkpoint(truncate)'); print('5 filled                          ',seen(b'NEWTEXT'))
c.execute('drop table t'); print('6 drop table with it on, no chkpt',seen(b'NEWTEXT'))
c.execute('pragma wal_checkpoint(truncate)'); print('6b and a checkpoint              ',seen(b'NEWTEXT'))
c.close(); shutil.rmtree(D); os.mkdir(D)
c=conn(p,'on'); fill(c,'NEWTEXT',6000); c.execute('pragma wal_checkpoint(truncate)')
m=0
while c.execute('select 1 from t limit 1').fetchone():
    c.execute('delete from t where id in (select id from t order by id limit 200)'); m=max(m,os.path.getsize(p+'-wal')); c.execute('pragma wal_checkpoint(truncate)')
print('7 deleted by 200, chkpt each: largest wal KB',m>>10,seen(b'NEWTEXT'))
c.close()
# a snapshot keeps the wal
shutil.rmtree(D); os.mkdir(D)
c=conn(p,'on'); fill(c,'NEWTEXT',50); c.execute('pragma wal_checkpoint(truncate)')
r=conn(p,'on'); r.execute('begin'); r.execute('select count(*) from t').fetchone(); c.execute("update t set k='x' "); c.execute('delete from t'); c.execute('pragma busy_timeout=300')
print('8 a long read beside an erasure: checkpoint says',c.execute('pragma wal_checkpoint(truncate)').fetchone(),seen(b'NEWTEXT')); r.execute('commit'); print('8b reader gone',c.execute('pragma wal_checkpoint(truncate)').fetchone(),seen(b'NEWTEXT'))
# exclusive
r.execute('pragma busy_timeout=200')
def tryx(w,f):
    try: print(w,f())
    except Exception as e: print(w,'ERR',e)
x=sqlite3.connect(p,isolation_level=None,timeout=0.2)
def excl():
    x.execute('pragma locking_mode=exclusive'); x.execute('begin immediate'); return 'got it'
tryx('9 exclusive while two others are open:',excl)
x.close(); c.close(); r.close()
x=sqlite3.connect(p,isolation_level=None,timeout=0.2)
tryx('9b exclusive, alone:',excl); 
y=sqlite3.connect(p,isolation_level=None,timeout=0.2)
tryx('9c another then reads:',lambda:y.execute('select count(*) from t').fetchone())
x.execute('commit'); tryx('9d and after the commit:',lambda:y.execute('select count(*) from t').fetchone()); x.close(); tryx('9e and after its close:',lambda:y.execute('select count(*) from t').fetchone())
shutil.rmtree(D)
