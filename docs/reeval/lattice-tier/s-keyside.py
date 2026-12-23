# Primal uSVP (GSA, ADPS16 "core-SVP" = 0.292*beta) for the key side of construction S,
# before and after one release z = x + c*y of a ternary pair, c a signed monomial.
import math
def delta(b): return ((math.pi*b)**(1.0/b)*b/(2*math.pi*math.e))**(1.0/(2*(b-1)))
def usvp(n_sec, m_max, logq, sd_s, sd_e, exact=0):
    """secret dim n_sec (sd sd_s), up to m_max noisy samples (sd sd_e), `exact` error-free equations.
    Lattice of (s, e, 1): dimension n_sec+m+1, volume q^(m+exact) after scaling s to the error's size."""
    best=None
    for m in range(max(50, n_sec//4), m_max+1, 8):
        d = n_sec + m + 1
        # rescale secret coordinates by sd_e/sd_s so the target is isotropic with per-coordinate sd_e
        logvol = (m+exact)*logq*math.log(2) + n_sec*math.log(sd_e/sd_s)
        for b in range(60, d, 1):
            lhs = math.log(sd_e)+0.5*math.log(b)
            rhs = (2*b-d-1)*math.log(delta(b)) + logvol/d
            if lhs <= rhs:
                if best is None or b < best[0]: best=(b,m)
                break
    return best
logq=25
n=5*256
# (1) fresh ternary pair, rank 5
b,m=usvp(n, n, logq, math.sqrt(2/3), math.sqrt(2/3)); print("rank5 ternary, no release : beta=%d m=%d core-SVP=%.1f"%(b,m,0.292*b))
n4=4*256
b,m=usvp(n4, n4, logq, math.sqrt(2/3), math.sqrt(2/3)); print("rank4 ternary, no release : beta=%d m=%d core-SVP=%.1f"%(b,m,0.292*b))
# (2) the report's stand-in: binary secret, ternary error
b,m=usvp(n, n, logq, 0.5, math.sqrt(2/3)); print("rank5 binary stand-in      : beta=%d m=%d core-SVP=%.1f"%(b,m,0.292*b))
# (3) after one release: per coefficient of z, P(|z|=2)=2/9 -> y known; P(|z|=1)=4/9 -> y in a known 2-set; P(z=0)=3/9 -> 3-set.
#     The same for the error y' from z' = u - A^T z, which is public once z is.
for rank in (4,5):
    n=rank*256
    known=round(n*2/9)
    n_u=n-known                 # unknown secret coordinates
    exact=known                 # samples whose error coordinate is known: exact linear equations
    m_noisy=n-known
    var=(4/7)*0.25+(3/7)*(2/3)  # centred: two-point (sd 1/2) w.p. 4/7, three-point w.p. 3/7
    sd=math.sqrt(var)
    b,m=usvp(n_u, m_noisy, logq, sd, sd, exact=exact)
    print("rank%d after one release   : unknown secret %d, exact equations %d, noisy %d, sd %.3f : beta=%d m=%d core-SVP=%.1f"%(rank,n_u,exact,m_noisy,sd,b,m,0.292*b))
    # substitute the exact equations: secret dimension n_u-exact, but substituted coordinates stop being short; the
    # lattice above keeps them short and counts the equations in the volume, which is the stronger attack.
# entropy check of the residual secret per coefficient
print("residual entropy per coefficient: %.3f bits"%((4/9)*1+(3/9)*math.log2(3)))

# (4) Repair candidates: the mask x (and x') a sum of k ternaries, the secret y (and y') ternary as today.
#     A coefficient of y is known exactly only when |z| = k+1. For the others the posterior of y is computed exactly
#     and the attack is costed with the average posterior variance (a lower bound on what the lattice attack sees,
#     since it treats soft information as a narrower error).
from itertools import product as _prod
def mask_law(k):
    law={0:1.0}
    for _ in range(k):
        new={}
        for v,p in law.items():
            for t in (-1,0,1): new[v+t]=new.get(v+t,0)+p/3
        law=new
    return law
print()
for k in (1,2,3,4,6):
    law=mask_law(k); known=0.0; var_acc=0.0; ent=0.0
    for z in range(-(k+1),k+2):
        post={y:law.get(z-y,0.0)/3 for y in (-1,0,1)}
        pz=sum(post.values())
        if pz==0: continue
        post={y:p/pz for y,p in post.items() if p>0}
        if len(post)==1: known+=pz; continue
        mean=sum(y*p for y,p in post.items()); var=sum((y-mean)**2*p for y,p in post.items())
        var_acc+=pz*var; ent+=pz*sum(-p*math.log2(p) for p in post.values())
    n=5*256; kn=round(n*known); n_u=n-kn; sd=math.sqrt(var_acc/(1-known))
    b,m=usvp(n_u, n_u, 25+max(0,math.ceil(math.log2((k+1)/2))), sd, sd, exact=kn)
    print("mask = sum of %d ternaries: known %.1f%%, posterior sd %.3f, entropy %.2f bits/coeff, |z|<=%d : rank 5 core-SVP after one release %.1f (modulus +%d bits)"
          %(k,100*known,sd,ent,k+1,0.292*b,max(0,math.ceil(math.log2((k+1)/2)))))
