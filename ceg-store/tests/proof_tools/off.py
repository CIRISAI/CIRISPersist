# off.py <cut|fault|full|kill|hurt>: takes one kind of damage out of the tests and the simulator, in ceg-store/ of the worktree it is run in. Never commit what it leaves.
import re,sys,glob
def ed(p,*prs):
    s=open(p).read()
    for a,b in prs:
        assert s.count(a)>=1,(p,a); s=s.replace(a,b)
    open(p,'w').write(s)
k=sys.argv[1]
if k=='cut':
    ed('src/sim/replay.rs',("        let mut r = self.replay(rng.next());\n        while r.done() < after && r.step() {}\n        r.disk(variant, rng)","        let _ = (after, variant);\n        let mut r = self.replay(rng.next());\n        while r.step() {}\n        r.disk(1, rng)"),
      ("    pub fn disk(&self, variant: u64, rng: &mut Rng) -> Disk {\n        let mut disk = Disk::default();","    pub fn disk(&self, variant: u64, rng: &mut Rng) -> Disk {\n        let variant = variant.clamp(1, 1);\n        let mut disk = Disk::default();"))
if k=='fault': ed('src/sim/mod.rs',("        self.state().faults.push((at, fault));","        _ = (at, fault);"))
if k=='full':
    ed('src/sim/mod.rs',("        self.state().free = bytes;","        _ = bytes;"),("        if more > 0 && self.due(Fault::Full) {","        if more > 0 && self.due(Fault::Full) && more == 0 {"))
if k=='kill': ed('src/sim/mod.rs',("        for op in &self.ops[..after] {","        let _ = after;\n        for op in &self.ops {"))
if k=='hurt':
    ed('src/sim/mod.rs',("*b ^= 1 << (bit % 8)","*b ^= 0 & 1 << (bit % 8)"),("        self.state().flips.push((read, bit));","        _ = (read, bit);"))
    for p in glob.glob('tests/proof_*.rs'):
        s=open(p).read()
        s=re.sub(r'\^= ',"^= 0 & ",s)
        s=s.replace(".fill(0)",".iter().for_each(drop)").replace(".fill(0x5A)",".iter().for_each(drop)")
        s=re.sub(r'(b|content|file|own|\.unwrap\(\)\))\.truncate\((?!e\.find|why)([^;]*?)\)(;|,)',r'\1.truncate((\2).max(usize::MAX))\3',s)
        s=re.sub(r'disk\.0\.remove\((name|\*name|&last\(of\)\?|&own\[1\]|&new)\)',r'disk.0.get(\1).cloned()',s)
        open(p,'w').write(s)
    ed('tests/proof_closed.rs',("        disk.0.remove(file);","        _ = disk.0.get(file);"),("        disk.0.insert(file.to_owned(), old);","        _ = old;"))
