# empties the moved table of a real old store in small steps, and counts what it takes
import sqlite3,os,sys,time
p=sys.argv[1]
c=sqlite3.connect(p,isolation_level=None); c.executescript('pragma journal_mode=wal;pragma synchronous=full;pragma secure_delete=on;pragma temp_store=memory;pragma locking_mode=exclusive;')
db0=os.path.getsize(p); w=0; m=0; T=time.time()
def ck():
    global w,m
    s=os.path.getsize(p+'-wal'); w+=s; m=max(m,s); c.execute('pragma wal_checkpoint(truncate)').fetchall()
word=b'person-'
def seen(): 
    n=0
    with open(p,'rb') as f:
        k=b''
        while (b:=f.read(1<<24)): n+=(k+b).count(word); k=b[-6:]
    return n
print('size MB',db0/1e6,'text seen',seen()); T=time.time()
for (n,) in c.execute("select name from sqlite_master where type='trigger' and tbl_name='ceg_statements'").fetchall(): c.execute(f'drop trigger {n}')
c.execute('pragma foreign_keys=off')
for (n,) in c.execute("select name from sqlite_master where type='index' and tbl_name in('ceg_statements','ceg_row_names') and sql is not null").fetchall(): c.execute(f'drop index {n}'); ck()
print('indexes dropped %.1f s, largest wal MB %.1f'%(time.time()-T,m/1e6))
for t in('ceg_row_names','ceg_statements'):
    wo=c.execute('select sql from sqlite_master where name=?',(t,)).fetchone()[0]
    while c.execute(f'delete from {t} where rowid in (select rowid from {t} limit {2000 if t!="ceg_statements" else 500})').rowcount: ck()
    c.execute(f'drop table {t}'); ck()
print('emptied %.1f s, written to the wal MB %.0f, largest wal MB %.1f, text seen %d, free pages %d'%(time.time()-T,w/1e6,m/1e6,seen(),c.execute('pragma freelist_count').fetchone()[0]))
T=time.time(); c.execute('vacuum'); ck(); print('vacuum %.1f s, file now MB %.2f, text seen %d'%(time.time()-T,os.path.getsize(p)/1e6,seen()), c.execute('pragma integrity_check').fetchone())
