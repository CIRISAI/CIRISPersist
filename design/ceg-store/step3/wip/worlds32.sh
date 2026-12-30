# worlds32.sh OUT: each of worlds 1..32 alone, three tests (binary shift.bin built from scene)
S=/tmp/claude-0/s/207146114900/scratchpad; export S O=$S/$1; mkdir -p $O; rm -f $O/*
one(){ n=$1; t=$2; KEPT_WORLDS=$n..$((n+1)) timeout 1500 $S/worlds.bin --exact $t --nocapture > $O/$n.$t 2>&1; echo "$n $t $?" >> $O/exit; }
export -f one
for n in $(seq 1 32); do for t in a_kept_reading_is_what_the_store_gives_now a_reading_stands_while_rows_come_that_it_did_not_ask_for; do echo $n $t; done; done | xargs -P 4 -L 1 bash -c 'one $0 $1'
for n in $(seq 1 32); do one $n a_reading_begun_before_a_change_is_not_kept_after_it; done
awk '{n[$2" "$3]++} END{for(k in n) print k, n[k]}' $O/exit; cd $O; grep -a "panicked" -A1 [0-9]*.* | grep -av "panicked\|^--\|see above\|the test body"
python3 - <<'P'
import re,glob
d={}
for f in glob.glob('*.a_*'):
    n,t=f.split('.',1); x=open(f,errors='replace').read()
    m=re.findall(r'^world \d+: \{\n(.*?)^\}',x,re.S|re.M)
    for k,v in (re.findall(r'"([^"]+)": (\d+)',m[0]) if m else []): d.setdefault((t[:22],k),{})[int(n)]=int(v)
for (t,k),v in sorted(d.items()):
    l=sorted([v.get(n,0) for n in range(1,33)]); print(t,'|',k,'| least',l[0],l)
P
