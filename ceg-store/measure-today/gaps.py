import sys
# after each put that returned: how many of the last ones came after the last sync that covers them
beh=0;h=[];pend=None;stretch=[];ev=[]
for l in open(sys.argv[1]):
    if 'a-put-has-returned' in l and 'resumed' not in l: ev.append('p')
    elif 'fdatasync' in l and 'store.db-wal' in l: ev.append('w')
    elif 'fdatasync' in l and 'store.db>' in l: ev.append('d')
# a sync of the WAL directly before one of the file is a checkpoint: all puts until then, the one that runs it too, are on the disk
i=0;first=True
for i,e in enumerate(ev):
    if e=='d':
        if not first: stretch.append(beh)
        first=False; beh=-1   # the put that ran the checkpoint returns after it and is safe
    elif e=='p':
        beh+=1
        if not first: h.append(beh)
h.sort(); print(len(h),'puts looked at;',len(stretch),'whole stretches:',min(stretch),'to',max(stretch),'puts; behind after a put: mean %.1f, middle %d, most %d'%(sum(h)/len(h),h[len(h)//2],h[-1]))
