"""Independent check for keygen-proofs.md.  Run: python3 -I keygen-late-check.py  (about 40 s, one core).
1. The late-corruption counterexample on a check of degree 2d: 12 members honest at the coin, sharing degree 4,
   three corruptions after the coin.  2. A randomized, exhaustive-over-challenges test of the derived-check claim
   (Theorem 2 of docs/horizon/04-precoin-commitment.md) at n = 7, f = 2, two late corruptions."""
import itertools, random, math
def inv(a,p): return pow(a%p,p-2,p)
def interp_eval(xs,ys,t,p):
    r=0
    for i,xi in enumerate(xs):
        num=den=1
        for j,xj in enumerate(xs):
            if i!=j: num=num*(t-xj)%p; den=den*(xi-xj)%p
        r=(r+ys[i]*num*inv(den,p))%p
    return r
def fits(xs,ys,d,p):
    """values on a polynomial of degree <= d? returns (ok, value at 0 of the interpolant through first d+1)"""
    if len(xs)<=d: return True,None
    bx,by=xs[:d+1],ys[:d+1]
    for x,y in zip(xs[d+1:],ys[d+1:]):
        if interp_eval(bx,by,x,p)!=y%p: return False,None
    return True,interp_eval(bx,by,0,p)

# 1. the instance: 12 members honest at the coin, sharing degree 4 (check degree 8), 3 late corruptions
p=3329; H=list(range(1,13)); d=4; e=3
vals=set()
for S in itertools.combinations(H,e):
    T=[x for x in H if x not in S]
    ok,at0=fits(T,[pow(x,2*d+1,p) for x in T],2*d,p); assert ok
    vals.add(at0)
print("1. distinct challenge values with a passing late triple:",len(vals),"of",math.comb(12,3),"triples; first-check late term numerator R=3,k=4,e=3:",3*((2*e+d+1)*e+1)+e)
# the theorem's hypothesis at the two degrees
print("   hypothesis 2e+k+1<=|H|: k=4:",2*e+4+1<=12," k=8:",2*e+8+1<=12)

# 2. randomized exhaustive test of the derived-check claim: n=7,f=2,e=2, field GF(p)
def test(p,trials,seed):
    rnd=random.Random(seed); n,f,e=7,2,2; pts=list(range(1,n+1))
    late=[S for s in range(e+1) for S in itertools.combinations(range(n),s)]
    worst=-9; viol=0
    for tr in range(trials):
        ev=lambda c,x: sum(ci*pow(x,i,p) for i,ci in enumerate(c))%p
        polys=[[rnd.randrange(p) for _ in range(f+1)] for _ in range(4)]   # blind of C1, x, b0, b1
        rows=[[ev(c,x) for x in pts] for c in polys]
        # adversarial errors on honest shares of any row (the blind of C1 included), at up to 3 positions
        for r in range(4):
            for j in rnd.sample(range(n),rnd.randrange(0,4)):
                rows[r][j]=(rows[r][j]+rnd.randrange(1,p))%p
        y=rnd.randrange(p)   # announced square, arbitrary
        w0,xv,b0,b1=rows
        z=[(pts[j]*b0[j]+pts[j]**2*b1[j])%p for j in range(n)]
        joint=0; edeg=0; lst=set()
        # candidate decodings: tuples of degree-f polys agreeing with x,b0,b1 outside a common set of <= e
        for S in late:
            T=[j for j in range(n) if j not in S]; xs=[pts[j] for j in T]
            oks=[fits(xs,[r[j] for j in T],f,p) for r in (xv,b0,b1)]
            if all(o for o,_ in oks): lst.add(tuple(tuple(interp_eval(xs[:f+1],[r[j] for j in T[:f+1]],t,p) for t in pts) for r in (xv,b0,b1)))
        for g0 in range(p):
          for g1 in range(p):
            for g2 in range(p):
              u=[(w0[j]+g0*xv[j]+g1*b0[j]+g2*b1[j])%p for j in range(n)]
              bad=False; passS=[]
              for S in late:
                T=[j for j in range(n) if j not in S]; xs=[pts[j] for j in T]
                if fits(xs,[u[j] for j in T],f,p)[0]:
                    passS.append((T,xs))
                    if not all(fits(xs,[r[j] for j in T],f,p)[0] for r in (xv,b0,b1)): bad=True
              edeg+=bad
              # square challenges gp for which some late set passes both checks with a WRONG square on H-S
              reach=set()
              for T,xs in passS:
                for gp in range(p):
                    ok,at0=fits(xs,[(z[j]+gp*(xv[j]*xv[j]-y))%p for j in T],2*f,p)
                    if ok and at0==0:
                        # is the relation violated by what H-S holds?  (only meaningful if x is a polynomial on T)
                        okx,x0=fits(xs,[xv[j] for j in T],f,p)
                        if (not okx) or (x0*x0-y)%p!=0: reach.add(gp)
              joint+=len(reach)
        pj=joint/p**4; pe=edeg/p**3; L=max(1,len(lst))
        worst=max(worst,pj-(pe+L/p))
        if pj>pe+L/p+1e-12: viol+=1
    return viol,worst
for p_,tr in ((11,80),(13,30)):
    v,w=test(p_,tr,2026)
    print(f"2. GF({p_}), {tr} random error patterns: violations of  joint <= Pr[E_deg] + L/p : {v}; largest (joint - bound) = {w:.5f}")
