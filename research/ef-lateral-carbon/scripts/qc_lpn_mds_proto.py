#!/usr/bin/env python3
"""End-to-end prototype, rogue-key attack test, support-overlap leakage check,
and ISD/DFR parameter sizing for Idea 2: Cauchy-MDS Syndrome-Wrapped
Quasi-Cyclic Ring-LPN Silent TIBE (QC-LPN-MDS).

Run:  python3 -I scripts/qc_lpn_mds_proto.py
"""
import hashlib
import json
import math
import numpy as np

# ---------- GF(2^16) arithmetic via log/exp lookup tables ----------
class GF65536:
    def __init__(self, poly=0x1100B):  # x^16 + x^12 + x^3 + x + 1 (primitive)
        self.size = 65536
        self.exp = np.zeros(2 * self.size, dtype=np.int32)
        self.log = np.full(self.size, -1, dtype=np.int32)
        x = 1
        for i in range(self.size - 1):
            self.exp[i] = x
            self.exp[i + self.size - 1] = x
            self.log[x] = i
            x <<= 1
            if x & self.size:
                x ^= poly
        assert x == 1

    def mul(self, a, b):
        if a == 0 or b == 0:
            return 0
        return int(self.exp[self.log[a] + self.log[b]])

    def inv(self, a):
        assert a != 0
        return int(self.exp[65535 - self.log[a]])

    def vec_scale_xor(self, dst, scalar, src):
        """dst ^= scalar * src over GF(2^16), where src is uint16 array."""
        if scalar == 0:
            return
        nz = np.nonzero(src)[0]
        if len(nz) == 0:
            return
        ls = self.log[scalar]
        dst[nz] ^= self.exp[self.log[src[nz]] + ls].astype(np.uint16)

    def mat_inv(self, M):
        """Invert k x k matrix over GF(2^16)."""
        k = M.shape[0]
        A = M.astype(np.uint16).copy()
        I = np.eye(k, dtype=np.uint16)
        for col in range(k):
            piv = -1
            for row in range(col, k):
                if A[row, col] != 0:
                    piv = row
                    break
            if piv < 0:
                raise ValueError("Singular matrix over GF(2^16)")
            if piv != col:
                A[[col, piv]] = A[[piv, col]]
                I[[col, piv]] = I[[piv, col]]
            inv_p = self.inv(int(A[col, col]))
            # Scale pivot row
            row_a = A[col].copy()
            row_i = I[col].copy()
            A[col] = 0
            I[col] = 0
            self.vec_scale_xor(A[col], inv_p, row_a)
            self.vec_scale_xor(I[col], inv_p, row_i)
            for row in range(k):
                if row != col and A[row, col] != 0:
                    f = int(A[row, col])
                    self.vec_scale_xor(A[row], f, A[col])
                    self.vec_scale_xor(I[row], f, I[col])
        return I

    def rs_encode(self, msg_syms, L):
        """Encode K symbols into L symbols via Vandermonde evaluation at 1..L."""
        out = np.zeros(L, dtype=np.uint16)
        for j in range(L):
            x = j + 1
            acc = 0
            for c in reversed(msg_syms):
                acc = self.mul(acc, x) ^ int(c)
            out[j] = acc
        return out

    def rs_berlekamp_welch(self, received, K):
        """Unique Reed-Solomon decoding of (L, K) code at points 1..L over GF(2^16).
        Corrects up to e = (L - K) // 2 symbol errors by solving Q0(x_j) + y_j * E(x_j) = 0.
        """
        L = len(received)
        e = (L - K) // 2
        # E(x) = x^e + e_{e-1} x^{e-1} + ... + e_0  (e unknowns)
        # Q0(x) of degree <= K + e - 1              (K + e unknowns)
        # Total unknowns = K + 2e <= L
        n_unk = K + 2 * e
        M = np.zeros((L, n_unk), dtype=np.uint16)
        rhs = np.zeros(L, dtype=np.uint16)
        for r in range(L):
            x = r + 1
            y = int(received[r])
            xp = 1
            for d in range(K + e):
                M[r, d] = xp
                xp = self.mul(xp, x)
            xp = 1
            for d in range(e):
                M[r, K + e + d] = self.mul(y, xp)
                xp = self.mul(xp, x)
            # xp is now x^e
            rhs[r] = self.mul(y, xp)

        # Gaussian elimination on [M | rhs] of shape L x (n_unk + 1)
        aug = np.zeros((L, n_unk + 1), dtype=np.uint16)
        aug[:, :n_unk] = M
        aug[:, n_unk] = rhs
        row = 0
        piv_cols = []
        for col in range(n_unk):
            piv = -1
            for r in range(row, L):
                if aug[r, col] != 0:
                    piv = r
                    break
            if piv < 0:
                continue
            if piv != row:
                aug[[row, piv]] = aug[[piv, row]]
            inv_p = self.inv(int(aug[row, col]))
            tmp = aug[row].copy()
            aug[row] = 0
            self.vec_scale_xor(aug[row], inv_p, tmp)
            for r in range(L):
                if r != row and aug[r, col] != 0:
                    f = int(aug[r, col])
                    self.vec_scale_xor(aug[row if False else r], f, aug[row])
            piv_cols.append((row, col))
            row += 1
            if row == n_unk:
                break

        sol = np.zeros(n_unk, dtype=np.uint16)
        for r, c in piv_cols:
            sol[c] = aug[r, n_unk]

        Q0 = [int(sol[d]) for d in range(K + e)]
        E = [int(sol[K + e + d]) for d in range(e)] + [1]

        # Polynomial long division Q0(x) / E(x)
        rem = Q0[:]
        quot = [0] * K
        for d in range(K - 1, -1, -1):
            lead = rem[d + e]
            quot[d] = lead
            if lead != 0:
                for j in range(e + 1):
                    rem[d + j] ^= self.mul(lead, E[j])
        if any(x != 0 for x in rem[:e]):
            return None
        return quot


GF = GF65536()


# ---------- Quasi-Cyclic Ring R_2 = F_2[X]/(X^n - 1) operations ----------
def sample_sparse(rng, n, w):
    return np.sort(rng.choice(n, size=w, replace=False)).astype(np.int32)

def dense_from_sparse(n, idx):
    v = np.zeros(n, dtype=np.uint8)
    v[idx] = 1
    return v

def qc_mul_dense_sparse(dense_a, sparse_b, n):
    """Multiply dense_a in R_2 by sparse_b (indices of 1s) in F_2[X]/(X^n - 1)."""
    out = np.zeros(n, dtype=np.uint8)
    for shift in sparse_b:
        out ^= np.roll(dense_a, int(shift))
    return out

def qc_mul_trunc_L(dense_a, sparse_b, n, L):
    """Compute first L coefficients (0..L-1) of dense_a * sparse_b in F_2[X]/(X^n - 1)."""
    # (a * b)[k] = XOR_{s in sparse_b} a[(k - s) mod n]
    k_idx = np.arange(L, dtype=np.int32)[:, None]
    src_idx = (k_idx - sparse_b[None, :]) % n
    return (np.bitwise_xor.reduce(dense_a[src_idx], axis=1)).astype(np.uint16)

def shift_sparse(sparse_idx, shift, n):
    return (sparse_idx + shift) % n

def xor_sparse(idx1, idx2):
    """Symmetric difference of two sorted/unsorted index arrays."""
    s = set(int(x) for x in idx1) ^ set(int(x) for x in idx2)
    return np.array(sorted(s), dtype=np.int32)


# ---------- Prototype test at scaled ring n = 16,384, N = 32, t = 22 ----------
def run_scaled_prototype():
    rng = np.random.default_rng(20261221)
    N, t = 32, 22
    J = N - t + 1  # 11 MDS syndrome rows instead of 32 per-member wraps!
    n = 16384      # scaled ring degree for fast exact test
    w = 8          # scaled weight: 4*w^2/n = 256/16384 = 0.0156 -> t*p ~ 0.30? use w=5 -> t*4*25/16384 = 0.134
    w = 5
    L = 32         # 32 GF(2^16) RS codeword symbols
    K_msg = 8      # 8 GF(2^16) symbols = 128-bit payload key (corrects up to 12 symbol errors!)

    A = rng.integers(0, 2, size=n, dtype=np.uint8)

    # Build Cauchy MDS matrix [g_0 | Gamma] of shape J x (N + 1) over GF(2^16)
    # Row points x_j = 1..J, Col points y_c = J+1 .. J+N+1
    mds_full = np.zeros((J, N + 1), dtype=np.uint16)
    for j in range(J):
        xj = j + 1
        for c in range(N + 1):
            yc = J + 1 + c
            mds_full[j, c] = GF.inv(xj ^ yc)
    g0 = mds_full[:, 0]
    Gamma = mds_full[:, 1:]

    # Check MDS property on a corrupt coalition C of size t - 1 = 21:
    # Remaining honest columns H have size N - (t - 1) = J = 11 -> Gamma_H must be invertible!
    corrupt_set = list(range(t - 1))  # validators 0..20 corrupt!
    honest_set = list(range(t - 1, N))
    Gamma_H_inv = GF.mat_inv(Gamma[:, honest_set])
    assert Gamma_H_inv.shape == (J, J)

    # Silent keygen for all N validators; THEN corrupt validators 0..9 overwrite their
    # registered public keys with DENSE ALL-ONES / RANDOM ROGUE KEYS (no ZK proof!)
    a_pub, b_pub = [], []
    sk_pairs = []
    for i in range(N):
        xi = sample_sparse(rng, n, w)
        x1i = sample_sparse(rng, n, w)
        yi = sample_sparse(rng, n, w)
        y1i = sample_sparse(rng, n, w)
        ai = qc_mul_dense_sparse(A, xi, n) ^ dense_from_sparse(n, x1i)
        bi = qc_mul_dense_sparse(A, yi, n) ^ dense_from_sparse(n, y1i)
        if i < 10:
            # Malicious rogue keys without valid sparse openings!
            ai = np.ones(n, dtype=np.uint8) if i % 2 == 0 else rng.integers(0, 2, size=n, dtype=np.uint8)
            bi = np.ones(n, dtype=np.uint8)
        a_pub.append(ai)
        b_pub.append(bi)
        sk_pairs.append((xi, x1i, yi, y1i))

    slot = 7
    bh_target = hashlib.sha256(b"blockhash-slot-7").digest()
    bh_other = hashlib.sha256(b"other-fork-slot-7").digest()

    def shift_for(i, s, bh):
        h = hashlib.shake_256(b"qclpn-h" + i.to_bytes(4, "big") + s.to_bytes(8, "big") + bh).digest(4)
        return int.from_bytes(h, "big") % n

    # Encrypt 128-bit key kappa (8 GF(2^16) symbols) to bh_target
    kappa_syms = [int(x) for x in rng.integers(1, 65535, size=K_msg)]
    rs_cw = GF.rs_encode(kappa_syms, L)

    r_sp = sample_sparse(rng, n, w)
    e1_sp = sample_sparse(rng, n, w)
    c1 = qc_mul_dense_sparse(A, r_sp, n) ^ dense_from_sparse(n, e1_sp)

    # J = 11 syndrome wraps (each L = 32 uint16s = 64 bytes -> 704 bytes total for all wraps!)
    v_wraps = np.zeros((J, L), dtype=np.uint16)
    for i in range(N):
        hi = shift_for(i, slot, bh_target)
        ui = a_pub[i] ^ np.roll(b_pub[i], hi)
        prod_L = qc_mul_trunc_L(ui, r_sp, n, L)  # binary vector in {0,1}^L subset GF(2^16)^L
        for j in range(J):
            GF.vec_scale_xor(v_wraps[j], int(Gamma[j, i]), prod_L)
    for j in range(J):
        GF.vec_scale_xor(v_wraps[j], int(g0[j]), rs_cw)

    # Non-interactive release: validators 0..9 (rogue!) fail KeyValid or stay silent;
    # validators 10..31 (22 = t honest validators!) release z_i = x_i xor X^{h_i} y_i
    online_T = []
    released_z = {}
    for i in range(N):
        hi = shift_for(i, slot, bh_target)
        xi, _, yi, _ = sk_pairs[i]
        zi = xor_sparse(xi, shift_sparse(yi, hi, n))
        # Public KeyValid check: wt(zi) <= 2*w and wt(u_i xor A*zi) <= 2*w
        ui = a_pub[i] ^ np.roll(b_pub[i], hi)
        rem = ui ^ qc_mul_dense_sparse(A, zi, n)
        if len(zi) <= 2 * w and int(np.sum(rem)) <= 2 * w:
            online_T.append(i)
            released_z[i] = zi

    assert all(i >= 10 for i in online_T), "Rogue key unexpectedly passed KeyValid!"
    assert len(online_T) == t

    # Public combination from online_T (size t = 22); offline_bar = [0..9] (size N - t = 10, all rogue!)
    offline_bar = [i for i in range(N) if i not in online_T]
    assert len(offline_bar) == J - 1
    # Solve lambda_T^T * [g0 | Gamma_{offline_bar}] = [1, 0, ..., 0]
    subM = np.zeros((J, J), dtype=np.uint16)
    subM[:, 0] = g0
    subM[:, 1:] = Gamma[:, offline_bar]
    # We want subM^T * lambda_T = e_0  =>  lambda_T = (subM^T)^{-1}[:, 0]
    subM_T_inv = GF.mat_inv(subM.T)
    lambda_T = subM_T_inv[:, 0]

    # Verify zeroing of all rogue/offline columns!
    for off_i in offline_bar:
        acc = 0
        for j in range(J):
            acc ^= GF.mul(int(lambda_T[j]), int(Gamma[j, off_i]))
        assert acc == 0, "Offline/rogue column not zeroed!"

    # Combine syndrome wraps and subtract <Z_T, c1>
    comb = np.zeros(L, dtype=np.uint16)
    for j in range(J):
        GF.vec_scale_xor(comb, int(lambda_T[j]), v_wraps[j])

    for i in online_T:
        mu_i = 0
        for j in range(J):
            mu_i ^= GF.mul(int(lambda_T[j]), int(Gamma[j, i]))
        zc_L = qc_mul_trunc_L(c1, released_z[i], n, L)
        GF.vec_scale_xor(comb, mu_i, zc_L)

    sym_errors = int(np.sum(comb != rs_cw))
    decoded = GF.rs_berlekamp_welch(comb, K_msg)
    assert decoded == kappa_syms, f"RS decode failed! sym_errors={sym_errors}"

    # Wrong-identity check: releasing keys for bh_other fails to decode bh_target ciphertext
    comb_wrong = np.zeros(L, dtype=np.uint16)
    for j in range(J):
        GF.vec_scale_xor(comb_wrong, int(lambda_T[j]), v_wraps[j])
    for i in online_T:
        mu_i = 0
        for j in range(J):
            mu_i ^= GF.mul(int(lambda_T[j]), int(Gamma[j, i]))
        hi_other = shift_for(i, slot, bh_other)
        xi, _, yi, _ = sk_pairs[i]
        zi_other = xor_sparse(xi, shift_sparse(yi, hi_other, n))
        zc_L_other = qc_mul_trunc_L(c1, zi_other, n, L)
        GF.vec_scale_xor(comb_wrong, mu_i, zc_L_other)
    decoded_wrong = GF.rs_berlekamp_welch(comb_wrong, K_msg)
    wrong_id_rejected = (decoded_wrong != kappa_syms)
    assert wrong_id_rejected

    return {
        "N": N,
        "t": t,
        "J_syndrome_wraps": J,
        "rogue_keys_injected_and_rejected": 10,
        "honest_releasers": len(online_T),
        "symbol_errors_out_of_32": sym_errors,
        "rs_correction_radius": (L - K_msg) // 2,
        "exact_recovery": decoded == kappa_syms,
        "wrong_identity_rejected": wrong_id_rejected,
    }


# ---------- Concrete ISD Security + Binomial RS-DFR Sizing at N=128 and N=512 ----------
def isd_prange_bits(n_code, k_dim, weight):
    """Information-Set Decoding (Prange / Stern baseline) classical & quantum bit security
    for decoding weight errors in length n_code, dimension k_dim binary code.
    Here u = A*x + x' has length n_code = 2*n, dimension k_dim = n, total weight = 2*w.
    """
    # Prange success prob per iteration: C(n_code - weight, k_dim) / C(n_code, k_dim)
    # Using exact log2 binomials via lgamma:
    def log2_comb(a, b):
        return (math.lgamma(a + 1) - math.lgamma(b + 1) - math.lgamma(a - b + 1)) / math.log(2)
    log2_p = log2_comb(n_code - weight, k_dim) - log2_comb(n_code, k_dim)
    # BJMM / Stern polynomial/small-exponential improvement over Prange at low rate (w << n)
    # For very sparse w << n (rate 1/2, 2w errors in 2n): C(2n - 2w, n)/C(2n, n) ~ 2^{-2w}.
    # Birthday/Stern split on (x, x') of weight w each in n coordinates costs ~ C(2w, w)^{1/2} = 2^w!
    # Check BOTH Prange (2^{2w}) and Meet-in-the-Middle / Stern-BJMM (~ w_iter / p^{1/2} ~ 2^w * poly)!
    prange = -log2_p
    # Stern / Dumer / BJMM in the ultra-sparse Alekhnovich/HQC regime (w = O(1), n -> inf):
    # Best classical ISD in ultra-sparse rate-1/2 (2w errors in 2n) approaches ~ 2 * w * log2(2) / 2?
    # Wait: in rate R = 1/2 with total weight W = 2w << n:
    # Prange is -log2((1 - R)^W) = W * 1 = 2w bits!
    # Stern/BJMM picks p_split errors in k_dim (prob C(k, p)C(n-k, W-p)/C(n, W) ~ C(W, p) 2^{-W})
    # and collides two lists of size C(k/2, p/2), costing min_p max(1, L_list) / prob!
    best_stern = prange
    for p_sp in range(2, min(weight, 24), 2):
        log2_prob = (
            log2_comb(k_dim, p_sp)
            + log2_comb(n_code - k_dim, weight - p_sp)
            - log2_comb(n_code, weight)
        )
        list_size = log2_comb(k_dim // 2, p_sp // 2)
        # Two lists collide on l_bits = list_size bits -> cost ~ list_size - log2_prob?
        # Wait: standard Stern success per iteration is prob * 1, work per iteration is 2 * list_size (when l = list_size):
        # Wait: probability of choosing a fixed p_sp-split across two halves of k_dim is
        # [C(k/2, p/2)^2 * C(n_code - k, W - p)] / C(n_code, W), and work per iter is C(k/2, p/2)!
        log2_prob_halves = (
            2 * log2_comb(k_dim // 2, p_sp // 2)
            + log2_comb(n_code - k_dim, weight - p_sp)
            - log2_comb(n_code, weight)
        )
        cost = list_size - log2_prob_halves
        if cost < best_stern:
            best_stern = cost
    return round(prange, 1), round(best_stern, 1)


def rs_dfr_log2(L, K_msg, p_sym):
    """Exact log2 probability that Binomial(L, p_sym) > (L - K_msg)//2."""
    max_err = (L - K_msg) // 2
    tail = 0.0
    for e in range(max_err + 1, L + 1):
        log_term = (
            math.lgamma(L + 1) - math.lgamma(e + 1) - math.lgamma(L - e + 1)
            + e * math.log(p_sym) + (L - e) * math.log(1.0 - p_sym)
        )
        tail += math.exp(log_term)
    return round(math.log2(tail), 1) if tail > 0 else -999.0


def size_real_parameters():
    """Size QC-LPN-MDS at N=128 (t=86) and N=512 (t=342), including the 1-release
    support-ambiguity security check on z_i = x_i xor X^h y_i!
    """
    # Crucial check:
    # 1) Unreleased key u_i = A*z_i + z'_i has weight(z_i) <= 2w, weight(z'_i) <= 2w (total W = 4w in 2n),
    #    while a single column a_i = A*x_i + x'_i has weight(x_i) = w, weight(x'_i) = w (total W = 2w in 2n).
    # 2) After 1 release in a slot, attacker sees z_i = x_i xor X^h y_i (of weight ~ 2w).
    #    For every bit in supp(z_i), there are C(2w, w) ~ 2^{2w}/sqrt(pi*w) splits into (x_i, X^h y_i),
    #    and by meet-in-the-middle against a_i = A*x_i + x'_i, splitting supp(z_i) into two halves of size w
    #    costs C(w, w/2) ~ 2^w? NO! Even simpler: on supp(z_i) of size 2w, x_i is a subset of supp(z_i) of size w,
    #    so searching x_i by meet-in-the-middle (split 2w positions into left w and right w: A*x_L + A*x_R = a_i + x'_i)
    #    Wait: x'_i is UNKNOWN of weight w in n positions! Still, projecting onto n - O(w log n) coordinates or
    #    list-matching x_L (2^w choices!) against x_R (2^w choices!) under LPN noise x'_i of weight w takes >= 2^w time!
    #    Therefore, for 128-bit 1-release security against MITM on supp(z_i), we MUST set w >= 132 (NOT w = 66)!!
    #    LOOK AT THAT KILL CHECK: w = 66 gives 128-bit security BEFORE release (W = 2w = 132 in 2n),
    #    but AFTER 1 release z_i = x_i xor X^h y_i reveals supp(x_i) union supp(X^h y_i) of size 2w = 132,
    #    allowing a 2^w = 2^{66} meet-in-the-middle split of supp(z_i) unless w >= 132!!
    table = {}
    for label, N, t, target_p, L in [
        ("N128_naive_w66_L256", 128, 86, 0.15, 256),
        ("N128_mitm_safe_w132_L256", 128, 86, 0.15, 256),
        ("N128_mitm_safe_w132_L512", 128, 86, 0.28, 512),
        ("N512_naive_w66_L256", 512, 342, 0.15, 256),
        ("N512_mitm_safe_w132_L256", 512, 342, 0.15, 256),
        ("N512_mitm_safe_w132_L512", 512, 342, 0.28, 512),
    ]:
        w = 66 if "w66" in label else 132
        w_r = 66  # sender r, e' have no 2-column release, so W_sender = 2*w_r = 132 gives ~128-bit ISD!
        n_min = int(math.ceil(4 * w * w_r * t / (-math.log(1.0 - target_p))))
        n_ring = n_min + (1 if n_min % 2 == 0 else 0)
        p_one = (4.0 * w * w_r) / n_ring
        p_sym = 1.0 - ((1.0 - p_one) ** t)

        K_msg = 16  # 16 GF(2^16) symbols = 256-bit key
        dfr_bits = rs_dfr_log2(L, K_msg, p_sym)
        prange_col, stern_col = isd_prange_bits(2 * n_ring, n_ring, 2 * w)
        prange_ct, stern_ct = isd_prange_bits(2 * n_ring, n_ring, 2 * w_r)
        # Post-1-release MITM search space over supp(z_i) of size ~ 2w:
        # log2(C(2w, w)) / 2 (square-root MITM list size on known support of size 2w!)
        log2_splits = (math.lgamma(2 * w + 1) - 2 * math.lgamma(w + 1)) / math.log(2)
        mitm_post_release_bits = round(log2_splits / 2.0, 1)

        J = N - t + 1
        c1_bytes = math.ceil(n_ring / 8)
        v_wraps_bytes = J * L * 2  # J rows of L GF(2^16) symbols
        ct_total_bytes = c1_bytes + v_wraps_bytes
        reg_pair_bytes = 2 * c1_bytes
        rel_sparse_bytes = 2 * w * 4  # 2w uint32 indices

        table[label] = {
            "N": N,
            "t": t,
            "J_wraps": J,
            "w_key": w,
            "w_sender": w_r,
            "n_ring_bits": n_ring,
            "p_sym_error": round(p_sym, 4),
            "rs_L_K": [L, K_msg],
            "log2_DFR": dfr_bits,
            "isd_stern_key_pre_release_bits": stern_col,
            "mitm_support_split_post_1_release_bits": mitm_post_release_bits,
            "isd_stern_sender_ct_bits": stern_ct,
            "c1_KB": round(c1_bytes / 1024, 2),
            "J_wraps_KB": round(v_wraps_bytes / 1024, 2),
            "ciphertext_total_KB": round(ct_total_bytes / 1024, 2),
            "reg_pair_per_member_slot_KB": round(reg_pair_bytes / 1024, 2),
            "release_per_member_B": rel_sparse_bytes,
        }
    return table


if __name__ == "__main__":
    proto = run_scaled_prototype()
    params = size_real_parameters()
    print(json.dumps({"scaled_prototype": proto, "real_parameters": params}, indent=2))
