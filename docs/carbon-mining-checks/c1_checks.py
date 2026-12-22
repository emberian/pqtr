import math, random
from math import comb
random.seed(1)
def is_prime(n):
    for p in (2,3,5,7,11,13,17,19,23,29,31,37):
        if n==p: return True
        if n%p==0: return False
    d,s=n-1,0
    while d%2==0: s+=1; d//=2
    for a in (2,3,5,7,11,13,17,19,23,29,31,37):
        x=pow(a,d,n)
        if x in (1,n-1): continue
        for _ in range(s-1):
            x=x*x%n
            if x==n-1: break
        else: return False
    return True
primes={'K8':0x1ffffffffe1001,'K9':0xfffffffffba001,'K10':0x1ffffffffffed001,'K10N':0x3fffffffffff0001}
psis={'K8':1127293743770373,'K9':9694209717969882,'K10':2218765806715868784,'K10N':3117707069289357666}
print("1. primes: prime / q mod 4096 / bits / psi^256==-1")
for k,q in primes.items():
    print("  ",k,is_prime(q),q%4096,q.bit_length(),pow(psis[k],256,q)==q-1)
# 2. Barrett as in field.rs
def barrett(q):
    s=q.bit_length(); mu=(1<<(2*s))//q
    worst=0
    for _ in range(200000):
        a=random.randrange(q); b=random.randrange(q)
        if random.random()<0.05: a=q-1-random.randrange(3); b=q-1-random.randrange(3)
        x=a*b
        xhi=x>>(s-2); assert xhi*mu < 1<<128
        qhat=(xhi*mu)>>(s+2)
        r=x-qhat*q
        assert 0<=r<3*q and r< 1<<64, (r,q)
        worst=max(worst,r//q)
        while r>=q: r-=q
        assert r==x%q
    return worst
print("2. Barrett exact; max pre-subtraction multiples of q:",{k:barrett(q) for k,q in primes.items()})
# 3. bit_drop error bound incl. wrap
def bit_drop(c,nu,q):
    r=(c+(1<<(nu-1)))>>nu
    return r if (r<<nu)<q else 0
ok=True
for k,q in primes.items():
    for nu in (3,10,23,24,31,45):
        for c in [0,1,(1<<(nu-1))-1,1<<(nu-1),q//2,q-(1<<(nu-1))-1,q-(1<<(nu-1)),q-1]+[random.randrange(q) for _ in range(2000)]:
            d=bit_drop(c,nu,q); e=(c-(d<<nu))%q; e=min(e,q-e)
            ok&= e<=1<<(nu-1) and d < (1<<(q.bit_length()-nu))
print("3. bit_drop error <= 2^(nu-1) and fits q_bits-nu bits:",ok)
# 4. FFT speedup
print("4. Horner 2000*1334 =",2000*1334,"; radix-2 2048-pt butterflies*1 mul =",1024*11,"; ratio = %.1f"%(2000*1334/(1024*11)))
# 5. L_max(|C|) = floor((n-|C|)/(t-|C|)) at (100,67)
n,t=100,67
rng=[c for c in range(34,67) if (n-c)//(t-c)==2]
print("5. L_max==2 for |C| in",(rng[0],rng[-1]),"; L_max(51) =",(n-51)//(t-51),"; at |C|=2f=66:",(n-66)//(t-66))
# 6. committee tails
def hyper_tail(N,K,c,m):
    return sum(comb(K,i)*comb(N-K,c-i) for i in range(m,min(K,c)+1))/comb(N,c)
print("6. P[>=11 corrupt in 32 of 100 (33 bad)] = %.3f ; P[>=67 corrupt in 200 of 2000 (666 bad)] = %.3f"%(hyper_tail(100,33,32,11),hyper_tail(2000,666,200,67)))
# 7. GS list decoding radius n - ceil(sqrt(n*(t-1)))
print("7. GS radius at (100, deg 66):",100-math.ceil(math.sqrt(100*66)),"; unique radius:",(100-67)//2)
# 8. smoothing constants (sigma convention = s/sqrt(2pi))
def eta(eps_log2,dim): return math.sqrt(math.log(2*dim*(1+2**eps_log2))/math.pi)/math.sqrt(2*math.pi)
print("8. sqrt(65)*eta_{2^-128}(Z) = %.2f ; sqrt(2)*eta_{2^-128}(Z^256) = %.2f"%(math.sqrt(65)*eta(128,1),math.sqrt(2)*eta(128,256)))
# 9. Attack-1 count: constraints 1 + 34 <= 67 ; agreement 34+33
print("9. Attack 1: free coefficients after fixing P'(0) and 34 honest points:",67-35,"; forged agreement:",34+33,">= t:",34+33>=67)
# 10. v1 wide sampler weights for sigma=2^37: ratio of the two top weights vs ladder
def weights(sigma,sb=18.0):
    tr=(sigma/sb)**2; w=[];ss=0.0;cur=1
    while ss+cur*cur*65.0<=tr: w.append(cur); ss+=cur*cur; cur*=8
    w.append(cur); ss+=cur*cur
    rem=max(tr-ss,0.0)
    if rem>=1.0:
        wa=min(int(math.floor(math.sqrt(0.5*rem))),8*cur)
        if wa>0:
            w.append(wa); rem2=max(rem-wa*wa,0.0); wb=min(int(round(math.sqrt(rem2))),8*max(wa,1))
            if wb>0: w.append(wb)
    return w
for s in (2**37,1.35*2**39,1.1*2**40,2**29):
    w=weights(s); got=18.0*math.sqrt(sum(x*x for x in w))
    print("10. sigma=2^%.2f weights tail %s  achieved/target=%.6f  gcd-top-two=%d"%(math.log2(s),w[-3:],got/s,math.gcd(w[-1],w[-2])))
