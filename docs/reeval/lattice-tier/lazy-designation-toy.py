# Exact check of the lazy-designation simulator (Lemma X of lattice-tier.md) on a toy:
# m dealers with iid "fresh parts" phi_j; the adversary sees a function of their sum (the public aggregate),
# then corrupts up to m-1 dealers one at a time, each choice a function of everything seen so far, and after
# every corruption sees a further function of the sum and of what it holds (a later release).
# Real world: the corrupted dealer's own phi_j is revealed.
# Simulator: holds m-1 known samples and one unknown; a corruption is answered with the next unused known sample.
from fractions import Fraction as F
from itertools import product
import random
supp=[-1,0,1,2]; pr={-1:F(1,7),0:F(3,7),1:F(2,7),2:F(1,7)}       # a lopsided law, to rule out accidents
def run(m, strat, obs, world):
    dist={}
    for phis in product(supp, repeat=m):
        p=F(1)
        for v in phis: p*=pr[v]
        total=sum(phis)
        view=[obs(0,total,())]
        if world=="real":
            val=lambda j,k: phis[j]              # dealer j's own part
        else:
            val=lambda j,k: phis[k]              # the k-th corruption gets the k-th known sample; phis[m-1] stays unknown
        seen=[]; corrupted=[]
        for k in range(m-1):
            j=strat(tuple(view), tuple(corrupted), m)
            if j is None: break
            corrupted.append(j); seen.append(val(j,k))
            view.append((j,seen[-1])); view.append(obs(k+1,total,tuple(seen)))
        key=tuple(view); dist[key]=dist.get(key,F(0))+p
    return dist
random.seed(7)
for trial in range(40):
    m=random.choice([2,3,4])
    table={}
    def strat(view, corrupted, m, table=table):
        k=(view,corrupted)
        if k not in table:
            free=[j for j in range(m) if j not in corrupted]
            table[k]=random.choice(free+[None])
        return table[k]
    a,b=random.randint(1,5),random.randint(2,6)
    obs=lambda k,total,seen,a=a,b=b: (a*total+k*sum(seen))%b if k%2==0 else (total*total+sum(seen))%(b+1)
    R=run(m,strat,obs,"real"); S=run(m,strat,obs,"sim")
    assert R==S, (trial,m)
print("40 random adaptive strategies, m in {2,3,4}: real and simulated views have identical exact laws")
# The simulator that keeps a fixed designated dealer and cannot answer its corruption is the one usable.md describes;
# the control below shows the check has teeth: answering a corruption with a sample that is NOT exchangeable
# with the others (here: always the constant 0) changes the law.
def run_bad(m,strat,obs):
    dist={}
    for phis in product(supp, repeat=m):
        p=F(1)
        for v in phis: p*=pr[v]
        total=sum(phis); view=[obs(0,total,())]; seen=[]; corrupted=[]
        for k in range(m-1):
            j=strat(tuple(view),tuple(corrupted),m)
            if j is None: break
            corrupted.append(j); seen.append(0); view.append((j,0)); view.append(obs(k+1,total,tuple(seen)))
        key=tuple(view); dist[key]=dist.get(key,F(0))+p
    return dist
table={}
def strat(view, corrupted, m, table=table):
    k=(view,corrupted)
    if k not in table:
        free=[j for j in range(m) if j not in corrupted]; table[k]=free[0]
    return table[k]
obs=lambda k,total,seen: (total+sum(seen))%5
print("control (wrong answers) differs from real:", run(3,strat,obs,"real")!=run_bad(3,strat,obs))
