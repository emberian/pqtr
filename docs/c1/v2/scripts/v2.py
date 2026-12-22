import sys; sys.path.insert(0, sys.argv[1])
from fast import primal
from math import log2, sqrt, log, pi, ceil
def eta(n, eps=2.0**-128): return sqrt(log(2*n*(1+1/eps))/pi)/sqrt(2*pi)
def design(name, d, qb, Qlog, Mbits, sig_s_post, hdkg, gamma, f, mdeal, sig_r, kappa=128):
    q = 2.0**qb; M = 2.0**Mbits; beta = q/(2*M)
    B = 2.0**Qlog * d * (2*M+1)**2/12
    s0t = sqrt(2)*eta(d)
    ss = sqrt(hdkg)*sig_s_post
    inv_target = 1/s0t**2 - 2/ss**2
    st = sqrt(2*B/inv_target)                       # sigma~_p needed
    spp = 1.17*sqrt(q)*eta(2*d)                      # sigma'_{p'} lower bound
    sp_post = sqrt(st**2 + spp**2)
    sdeal = sqrt(2.5)*sp_post                        # V3S leakage factor
    conv_ok = (spp/sp_post)*st >= eta(d)
    l2_worst = (f*gamma + sqrt(mdeal - f)) * sdeal * sqrt(d)   # f malicious at gamma slack + honest rest
    l2_hon = sqrt(mdeal) * sdeal * sqrt(d)
    def noise(l2):
        pterm = sig_r*sqrt(2)*l2
        c1term = sig_r*(beta/sqrt(12))*sqrt(d)
        std = sqrt(pterm**2 + c1term**2)
        tail = sqrt(2*log(2.0**(kappa) * d))
        return std*tail
    nw, nh = noise(l2_worst), noise(l2_hon)
    print(f"{name}: d={d} q=2^{qb} Q=2^{Qlog} M=2^{Mbits} beta=2^{log2(beta):.1f} B=2^{log2(B):.2f}")
    print(f"   sigma0_target={s0t:.3f} sigma_s_hon={ss:.1f} sigma~_p=2^{log2(st):.2f} sigma'_p'>=2^{log2(spp):.2f} sigma_p_deal=2^{log2(sdeal):.2f} conv_ok={conv_ok}")
    print(f"   dec noise (kappa={kappa}): worst-case dealers 2^{log2(nw):.2f}, honest dealers 2^{log2(nh):.2f}; q/4=2^{qb-2}; margin worst {qb-2-log2(nw):+.2f} bits")
    zinf = 8*sqrt(2)*l2_worst/sqrt(d)  # rough per-coeff tail of key
    Bz = sqrt(2*l2_worst**2 + d*(M)**2 + (l2_worst*spp/sp_post)**2)
    print(f"   B_z (L2, worst) ~ 2^{log2(Bz):.2f}  (2B_z < q: {2*Bz < q})")
    print(f"   core-SVP ek (RLWE n=m={d}, sigma0={s0t:.2f}):", primal(q, d, d, s0t))
    print(f"   core-SVP ct (u0 only, n=m={d}, sigma_r={sig_r}):", primal(q, d, d, sig_r))
design("P-R2048", 2048, 60, 40, 11, 4.0, 34, 8.0, 33, 34, 1.0)
design("P-R4096", 4096, 61, 40, 11, 4.0, 34, 8.0, 33, 34, 1.0)
design("P-R2048-honestslack2", 2048, 59, 40, 11, 4.0, 34, 2.0, 33, 34, 1.0)
