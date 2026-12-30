# In ceg-store/: do all plants of proof_breakages.py still fit the source? Prints [] and how many there are.
s=open('tests/proof_breakages.py').read()
a=s.index("C,L,P,T"); b=s.index("only = sys.argv"); FULL='';TOP=''
exec(s[a:b]); print([(n,f,open(f).read().count(x)) for n,e,_ in M for f,x,_ in e if open(f).read().count(x)!=1], len(M))
