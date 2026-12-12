"""Compare two multi_permission_benchmark output directories (baseline, candidate)."""
import csv,statistics as st,sys
B,F=sys.argv[1],sys.argv[2]
def load(d,f): return list(csv.DictReader(open(f"{d}/{f}")))
def med(xs): return st.median(xs)
print("== positive (median over reps; warmup excluded by tool) ==")
print(f"{'config':15}{'mode':7}{'k':>3} | {'vp_bytes/VP B':>14}{'F':>8}{'d%':>7} | {'gen_us/VP B':>12}{'F':>9} | {'verify_us/VP B':>14}{'F':>9}{'d%':>7}")
pb,pf=load(B,"positive.csv"),load(F,"positive.csv")
keys=sorted({(r['config'],r['mode'],int(r['k'])) for r in pb})
for c,m,k in keys:
    sel=lambda rows:[r for r in rows if r['config']==c and r['mode']==m and int(r['k'])==k and r['ok']=='true']
    b,f=sel(pb),sel(pf)
    if not b or not f: continue
    per=lambda rows,col:[float(r[col])/int(r['n_vps']) for r in rows]
    vb,vf=med(per(b,'vp_bytes')),med(per(f,'vp_bytes'))
    gb,gf=med(per(b,'gen_us')),med(per(f,'gen_us'))
    tb,tf=med(per(b,'verify_us')),med(per(f,'verify_us'))
    print(f"{c:15}{m:7}{k:>3} | {vb:14.0f}{vf:8.0f}{100*(vf-vb)/vb:7.1f} | {gb:12.0f}{gf:9.0f} | {tb:14.0f}{tf:9.0f}{100*(tf-tb)/tb:7.1f}")
print("== negatives: outcome per case (rows, rejected) ==")
import collections
outcomes=[]
for d in (B,F):
    n=load(d,"negative.csv")
    c=collections.Counter((r['case'],r['rejected']) for r in n)
    outcomes.append(c); print(d.rstrip('/').split('/')[-1], len(n), "rows", sorted(c.items()))
print("identical negative outcomes:", outcomes[0]==outcomes[1])
print("== issuance (median) ==")
ib,if_=load(B,"issuance.csv"),load(F,"issuance.csv")
for kind in ("root","child"):
    b=[r for r in ib if r['kind']==kind]; f=[r for r in if_ if r['kind']==kind]
    print(kind, "bytes", med([int(r['credential_bytes']) for r in b]), "->", med([int(r['credential_bytes']) for r in f]),
          "| issue_us", round(med([float(r['issue_us']) for r in b])), "->", round(med([float(r['issue_us']) for r in f])),
          "| accumulated_elements", set(r['accumulated_elements'] for r in b), set(r['accumulated_elements'] for r in f))
