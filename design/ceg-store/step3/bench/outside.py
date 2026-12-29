"""Which doors read rows outside a read door (../OUTSIDE.md). Goes by names: a list to look at.

    python3 outside.py PERSIST_CHECKOUT/src"""
import re,sys,pathlib,collections
exec(open(pathlib.Path(__file__).with_name('unanswered.py')).read().split('traits={}')[0])
R=pathlib.Path(sys.argv[1]); F={}; use={}
files=[f for f in R.rglob('*.rs') if str(f.relative_to(R)).startswith(('ask/','engine')) and 'test' not in f.name and 'invariants' not in f.name]
for f in files:
    rel=str(f.relative_to(R)); t=strip(f.read_text())
    t=re.split(r'#\[cfg\(test\)\]\s*(?:pub )?mod \w+\s*\{',t)[0]
    u={}
    for m in re.finditer(r'\buse\s+([^;]+);',t):
        s=re.sub(r'\s+','',m[1])
        for g in re.finditer(r'(\w+)::\{([^{}]*)\}',s):
            for n in g[2].split(','):
                a=re.fullmatch(r'(\w+)(?:as(\w+))?',n)
                if a: u[n]=g[1]
        a=re.search(r'(\w+)::(\w+)$',s)
        if a: u[a[2]]=a[1]
    use[rel]=u
    for m in re.finditer(r'\n( *)((?:pub(?:\([a-z: ]+\))? )?)(?:const )?(async )?fn (\w+)',t):
        j=m.end(); d=0
        while not(d==0 and t[j] in '{;'): d+=t[j] in '([';d-=t[j] in ')]';j+=1
        if t[j]==';':continue
        F.setdefault((rel,m[4]),[]).append((t.count('\n',0,m.start())+2,m[2].strip(),bool(m[3]),t[j:close(t,j)+1]))
stem=collections.defaultdict(list)
for (rel,n) in F: stem[(pathlib.Path(rel).stem,n)].append((rel,n))
HELD=re.compile(r'(?:rows::|[^\w.:])held(?:_in)?\s*\(|DOOR\.scope')
def held(rel,b): return bool(re.search(r'rows::held(_in)?\s*\(',b)) or (rel=='ask/rows.rs' and bool(re.search(r'(?<![\w.:])held(_in)?\(\s*dir',b)))
G={}
for k,vs in F.items():
    out=set()
    for (ln,pub,asy,b) in vs:
        if held(k[0],b): continue
        for m in re.finditer(r'((?:\w+\s*::\s*)*)(\w+)\s*(?:::<[^>]*>)?\(',b):
            pre=[x for x in re.split(r'\s*::\s*',m[1]) if x]; n=m[2]
            before=b[max(0,m.start()-1)]
            if before=='.':
                if re.search(r'\b(self|e|engine)\s*\.$',b[:m.start()]) and k[0].startswith('engine'):
                    out|={x for x in F if x[1]==n and x[0].startswith('engine')}
                continue
            if pre:
                mod=pre[-1]
                if mod=='super' or mod=='Self' or mod=='self': c=[(k[0],n)]
                else: c=stem.get((mod,n),[])
            else:
                c=[(k[0],n)] if (k[0],n) in F else stem.get((use[k[0]].get(n,''),n),[])
            out|={x for x in c if x in F}
    G[k]=out-{k}
T={('ask/rows.rs','load_row'),('ask/voice_gate.rs','is_proven')}|{x for x in F if x[1]=='load_row'}
rev=collections.defaultdict(set)
for a,bs in G.items():
    for b in bs: rev[b].add(a)
nxt={}; q=collections.deque(T); seen=set(T)
while q:
    x=q.popleft()
    for y in rev[x]:
        if y not in seen: seen.add(y); nxt[y]=x; q.append(y)
def path(x):
    p=[]
    while x in nxt: x=nxt[x]; p.append(pathlib.Path(x[0]).stem+'::'+x[1])
    return p
eng=[k for k in F if k[0].startswith('engine') and any(v[1]=='pub' and v[2] for v in F[k])]
rows_=sorted(k for k in eng if k in seen)
print(len(eng),'pub async Engine doors;',len(rows_),'reach a row outside')
for k in rows_: print(f"{k[0]}:{F[k][0][0]} {k[1]}  <- {' < '.join(path(k)[:7])}")
pubs=sorted(k for k in F if k[0].startswith('ask/') and k in seen and any(v[1]=='pub' and v[2] for v in F[k]))
print(len(pubs),'pub async in ask'); 
c=collections.Counter(k[0] for k in pubs); print(c)
