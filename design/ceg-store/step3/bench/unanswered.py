"""Which questions of the Kernel, that have a default, Persist does not answer. READS source, runs nothing.

    python3 unanswered.py KERNEL_CHECKOUT/crates/ciris-kernel/src PERSIST_CHECKOUT/src

One line each: where Persist implements the trait, for which type, the method, where the Kernel has it, its default.
A method that a macro writes would be missed."""
import re,sys,pathlib
def strip(t):  # blank comments and strings, keep the length and the lines
    def b(m): return re.sub(r'[^\n]',' ',m.group(0))
    return re.sub(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])\'',b,t,flags=re.S)
def close(t,i):
    d=0
    for j in range(i,len(t)):
        if t[j]=='{': d+=1
        elif t[j]=='}':
            d-=1
            if d==0: return j
def fns(t,a,b):
    out={}; i=a
    while True:
        m=re.compile(r'\bfn\s+(\w+)').search(t,i,b)
        if not m: return out
        j=m.end(); d=0
        while not (d==0 and t[j] in '{;'):
            d+= t[j] in '([' ; d-= t[j] in ')]'; j+=1
        if t[j]=='{': e=close(t,j); out[m[1]]=(m.start(),True,(j,e)); i=e
        else: out[m[1]]=(m.start(),False,None); i=j
traits={}
for f in sorted(pathlib.Path(sys.argv[1]).rglob('*.rs')):
    raw=f.read_text(); t=strip(raw)
    for m in re.finditer(r'\bpub trait (\w+)',t):
        i=t.index('{',m.end()); e=close(t,i)
        traits.setdefault(m[1],[]).append((str(f.relative_to(sys.argv[1])),raw,fns(t,i+1,e)))
print(len(traits),'pub traits; twice named:',[k for k,v in traits.items() if len(v)>1])
seen=0
for f in sorted(pathlib.Path(sys.argv[2]).rglob('*.rs')):
    raw=f.read_text(); t=strip(raw)
    for m in re.finditer(r'\bimpl\b(?:\s*<[^{;]*?>)?\s+([\w:]*?)(\w+)(?:<[^{;]*?>)?\s+for\s+([^{;]+?)\s*(?:where[^{]*)?\{',t):
        if m[2] not in traits: continue
        i=m.end()-1; has=fns(t,i+1,close(t,i)); seen+=1
        for (kf,kraw,tf) in traits[m[2]]:
            for n,(at,dflt,body) in tf.items():
                if dflt and n not in has:
                    b=re.sub(r'\s+',' ',kraw[body[0]:body[1]+1])
                    print(f"{f.relative_to(sys.argv[2])}:{t[:m.start()].count(chr(10))+1} | {m[2]} for {m[3].strip()[:30]} | {n} | {kf}:{kraw[:at].count(chr(10))+1} | {b[:150]}")
print(seen,'impls looked at')
